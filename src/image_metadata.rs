//! Shared, offline image parser used by the archive viewer and health checks.
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const OUTPUT_LIMIT: u64 = 256 * 1024;
const PNG: &[u8] = include_bytes!("../resources/image-metadata/health.png");
const JPEG: &[u8] = include_bytes!("../resources/image-metadata/health.jpg");
struct Tool { root: Option<PathBuf>, expected_version: Option<String> }
fn checked_executable(path: &Path) -> Result<(), String> {
    #[cfg(unix)] {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let info=std::fs::metadata(path).map_err(|_|format!("Required metadata dependency is missing: {}",path.display()))?;
        if !info.is_file() || info.permissions().mode()&0o111==0 || info.permissions().mode()&0o022!=0 ||
            (info.uid()!=0 && info.uid()!=unsafe{libc::geteuid()}) {
            return Err(format!("Metadata dependency has unsafe ownership or permissions: {}",path.display()));
        }
    }
    Ok(())
}
fn tool() -> Result<Tool,String> {
    if !cfg!(all(target_os="linux",target_arch="x86_64")) {return Err("Image metadata isolation is supported on Linux x86-64".into());}
    checked_executable(Path::new("/usr/bin/bwrap"))?;
    checked_executable(Path::new("/usr/bin/perl"))?;
    let exe=std::env::current_exe().map_err(|e|e.to_string())?;
    let base=exe.parent().ok_or("Invalid metadata runtime location")?;
    let bundled=base.join("setup-ui/exiftool");
    if base.join("package-baseline.json").exists() {
        #[cfg(target_os="linux")]
        crate::linux_setup::verify_current_package()?;
        if !bundled.join("exiftool").is_file(){return Err("Bundled ExifTool is missing; reinstall the package".into());}
    }
    if bundled.join("exiftool").is_file() {
        let provenance=std::fs::read(bundled.join("provenance.json")).map_err(|e|e.to_string())?;
        if provenance.len()>128*1024{return Err("ExifTool provenance exceeds its limit".into());}
        let provenance:Value=serde_json::from_slice(&provenance).map_err(|_|"Invalid ExifTool provenance")?;
        let version=provenance["version"].as_str().ok_or("Missing bundled ExifTool version")?.to_owned();
        return Ok(Tool{root:Some(bundled),expected_version:Some(version)});
    }
    // Standalone development binaries can use the explicitly installed distro tool.
    checked_executable(Path::new("/usr/bin/exiftool"))?;
    Ok(Tool{root:None,expected_version:None})
}
fn parse_output(bytes:&[u8]) -> Result<Value,String> {
    if bytes.len()as u64>OUTPUT_LIMIT{return Err("ExifTool metadata exceeded its output limit".into());}
    let parsed:Value=serde_json::from_slice(bytes).map_err(|_|"ExifTool returned invalid JSON")?;
    let items=parsed.as_array().filter(|items|items.len()==1).ok_or("ExifTool must return one image record")?;
    let object=items[0].as_object().ok_or("ExifTool returned no image metadata")?;
    if object.keys().any(|key|key=="Error"||key.ends_with(":Error")){return Err("ExifTool rejected the image".into());}
    let version=object.get("ExifTool:ExifToolVersion").ok_or("ExifTool returned no tool version")?;
    let version=version.as_str().map(str::to_owned).unwrap_or_else(||version.to_string());
    if version.is_empty()||version.len()>32||!version.bytes().all(|b|b.is_ascii_digit()||b==b'.'){return Err("ExifTool returned an invalid version".into());}
    let mut tags=Vec::new();
    for (key,value)in object {
        if key=="SourceFile"||key.starts_with("System:"){continue;}
        if tags.len()>=150{break;}
        let text=match value{Value::String(v)=>v.clone(),Value::Number(v)=>v.to_string(),Value::Bool(v)=>v.to_string(),_=>continue};
        tags.push(json!({"name":key,"value":text.chars().take(400).collect::<String>()}));
    }
    Ok(json!({"tool":"ExifTool","version":version,"tags":tags,"truncated":object.len()>150}))
}
fn extract_with(tool:&Tool,bytes:Vec<u8>) -> Result<Value,String> {
    if bytes.len()as u64>crx_local_host::source_view::MAX_IMAGE_PREVIEW{return Err("Image exceeds the 4 MiB metadata limit".into());}
    if crx_local_host::source_view::image_mime(&bytes).is_none(){return Err("Metadata input is not a supported raster image".into());}
    let mut cmd=Command::new("/usr/bin/bwrap");
    cmd.args(["--unshare-user","--unshare-net","--unshare-pid","--unshare-ipc","--unshare-uts","--cap-drop","ALL",
        "--die-with-parent","--new-session","--clearenv","--ro-bind","/usr","/usr","--ro-bind","/lib","/lib",
        "--ro-bind","/lib64","/lib64","--proc","/proc","--dev","/dev","--size","16777216","--tmpfs","/tmp",
        "--chdir","/tmp","--setenv","HOME","/tmp","--setenv","LANG","C","--setenv","PATH","/usr/bin"]);
    if let Some(root)=&tool.root {
        cmd.args(["--ro-bind"]).arg(root).arg("/exiftool").args(["--","/usr/bin/perl","-I/exiftool/lib","/exiftool/exiftool"]);
    }else{cmd.args(["--","/usr/bin/exiftool"]);}
    cmd.args(["-config","","-json","-n","-G1","-a","-s","-"]).env_clear()
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(target_os="linux")] {
        use std::os::unix::process::CommandExt;
        unsafe {cmd.pre_exec(||{
            for (kind,limit)in [(libc::RLIMIT_AS,512*1024*1024),(libc::RLIMIT_CPU,5),(libc::RLIMIT_FSIZE,1024*1024)] {
                let limits=libc::rlimit{rlim_cur:limit,rlim_max:limit};
                if libc::setrlimit(kind,&limits)!=0{return Err(std::io::Error::last_os_error());}
            }
            Ok(())
        });}
    }
    let mut child=cmd.spawn().map_err(|e|format!("Cannot start isolated ExifTool: {e}"))?;
    let mut stdin=child.stdin.take().ok_or("ExifTool input unavailable")?;
    let stdout=child.stdout.take().ok_or("ExifTool output unavailable")?;
    let stderr=child.stderr.take().ok_or("ExifTool error output unavailable")?;
    let input=std::thread::spawn(move||stdin.write_all(&bytes));
    let output=std::thread::spawn(move||{let mut out=Vec::new();stdout.take(OUTPUT_LIMIT+1).read_to_end(&mut out).map(|_|out)});
    let errors=std::thread::spawn(move||{let mut out=Vec::new();stderr.take(16*1024+1).read_to_end(&mut out).map(|_|out)});
    let deadline=Instant::now()+Duration::from_secs(8);
    let status=loop {
        match child.try_wait() {
            Ok(Some(status))=>break Ok(status),
            Ok(None)if Instant::now()<deadline=>std::thread::sleep(Duration::from_millis(15)),
            other=>{let _=child.kill();let _=child.wait();break Err(match other{Err(e)=>e.to_string(),_=>"Isolated ExifTool timed out".into()});}
        }
    };
    let input=input.join().map_err(|_|"ExifTool input thread failed")?;
    let output=output.join().map_err(|_|"ExifTool output thread failed")?.map_err(|e|e.to_string())?;
    let errors=errors.join().map_err(|_|"ExifTool error thread failed")?.map_err(|e|e.to_string())?;
    let status=status?;
    if !status.success(){return Err(format!("ExifTool extraction failed: {}",String::from_utf8_lossy(&errors).chars().take(1500).collect::<String>()));}
    input.map_err(|e|format!("Cannot send image to ExifTool: {e}"))?;
    let mut result=parse_output(&output)?;
    if tool.expected_version.as_ref().is_some_and(|v|result["version"]!=*v){return Err("ExifTool version differs from the bundled runtime".into());}
    result["source"]=json!(if tool.root.is_some(){"bundled"}else{"system"});
    Ok(result)
}
pub fn extract(bytes:Vec<u8>) -> Result<Value,String> {extract_with(&tool()?,bytes)}
fn tag<'a>(result:&'a Value,name:&str)->Option<&'a str>{result["tags"].as_array()?.iter().find(|tag|tag["name"]==name)?["value"].as_str()}
fn validate_fixture(result:&Value,kind:&str)->Result<(),String>{
    let expected=match kind {
        "png"=>vec![("File:FileType","PNG"),("PNG:ImageWidth","2"),("PNG:ImageHeight","3"),("PNG:Description","CRX Local Analyzer PNG health fixture"),("PNG:Author","midnightcomms")],
        "jpeg"=>vec![("File:FileType","JPEG"),("File:ImageWidth","3"),("File:ImageHeight","2"),("IFD0:ImageDescription","CRX Local Analyzer JPEG health fixture"),("IFD0:Artist","midnightcomms")],
        _=>return Err("Unknown image health fixture".into())};
    for (name,value)in expected{if tag(result,name)!=Some(value){return Err(format!("{kind} metadata fixture mismatch: {name}"));}}
    if result["tags"].as_array().is_some_and(|tags|tags.iter().any(|t|t["name"].as_str().is_some_and(|n|n.ends_with(":Warning")))) {return Err(format!("{kind} metadata fixture produced a warning"));}
    Ok(())
}
pub fn self_test()->Value{
    let tool=match tool(){Ok(tool)=>tool,Err(error)=>return json!({"passed":false,"execution_tested":false,"phase":"dependencies","error":error})};
    let mut fixtures=Vec::new();
    for (kind,bytes)in [("png",PNG),("jpeg",JPEG)] {
        let result=match extract_with(&tool,bytes.to_vec()){Ok(result)=>result,Err(error)=>return json!({"passed":false,"execution_tested":true,"phase":"extraction","fixture":kind,"error":error})};
        if let Err(error)=validate_fixture(&result,kind){return json!({"passed":false,"execution_tested":true,"phase":"validation","fixture":kind,"error":error});}
        fixtures.push(json!({"format":kind,"sha256":format!("{:x}",Sha256::digest(bytes)),"dimensions_and_embedded_tags_verified":true,"version":result["version"],"source":result["source"]}));
    }
    // ExifTool can return partial metadata and a warning for a truncated file.
    // Such output must never satisfy the health fixture's required fields.
    if extract_with(&tool,b"\x89PNG\r\n\x1a\ninvalid".to_vec()).is_ok_and(|result|validate_fixture(&result,"png").is_ok()){
        return json!({"passed":false,"execution_tested":true,"phase":"negative_control","error":"Malformed PNG satisfied the health fixture"});
    }
    json!({"passed":true,"execution_tested":true,"fixtures":fixtures,"malformed_fixture_rejected":true,"network_namespace":true,"host_home_mounted":false,"temporary_image_files_created":false})
}
#[cfg(test)]mod tests{
    use super::*;
    #[test]fn rejects_invalid_output_and_tool_errors(){for bytes in [b"invalid".as_slice(),b"[]",b"[{},{}]",b"[{\"ExifTool:Error\":\"bad\"}]",b"[{}]"]{assert!(parse_output(bytes).is_err());}}
    #[test]fn removes_host_fields_and_requires_actual_fixture_values(){
        let result=parse_output(br#"[{"ExifTool:ExifToolVersion":13.68,"SourceFile":"private","System:Directory":"private","PNG:ImageWidth":2}]"#).unwrap();
        assert!(tag(&result,"System:Directory").is_none());assert!(tag(&result,"SourceFile").is_none());
        assert!(validate_fixture(&result,"png").is_err());
    }
    #[test]fn fixture_validation_rejects_changed_dimensions_and_missing_embedded_tags(){
        let mut result=parse_output(br#"[{"ExifTool:ExifToolVersion":13.68,"File:FileType":"PNG","PNG:ImageWidth":2,"PNG:ImageHeight":3,"PNG:Description":"CRX Local Analyzer PNG health fixture","PNG:Author":"midnightcomms"}]"#).unwrap();
        validate_fixture(&result,"png").unwrap();result["tags"].as_array_mut().unwrap().iter_mut().find(|t|t["name"]=="PNG:ImageWidth").unwrap()["value"]=json!("wrong");assert!(validate_fixture(&result,"png").is_err());
    }
}
