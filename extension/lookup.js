// Offline lookup helpers shared by the popup and its local regression tests.
window.extensionLookup = {
  query(value) {
    let query = String(value ?? "").trim();
    try {
      const url = new URL(query);
      if (url.protocol === "https:" && ["chromewebstore.google.com", "chrome.google.com"].includes(url.hostname)) {
        const id = url.pathname.split("/").filter(Boolean).at(-1)?.toLowerCase();
        if (/^[a-p]{32}$/.test(id ?? "")) query = id;
      }
    } catch { /* Plain names and IDs need no URL parsing. */ }
    return /^[a-p]{32}$/i.test(query) ? query.toLowerCase() : query;
  },
  installed(all, value, ownId) {
    const query = this.query(value).toLowerCase();
    if (!query) return [];
    return all.filter(item => item.type === "extension" && item.id !== ownId &&
      (item.id === query || item.name.toLowerCase().includes(query)))
      .map(item => ({id:item.id,name:item.name,version:item.version,enabled:item.enabled,
        install_type:item.installType,source_type:"installed"}));
  },
  identifier(value) {
    const id=this.query(value);
    return /^[a-p]{32}$/.test(id)?{id,name:`ID: ${id}`,source_type:"entered_id",name_is_identifier:true}:null;
  },
  combine(installed, local) {
    const found = new Map();
    for (const item of [...installed, ...local]) {
      if (/^[a-p]{32}$/.test(item?.id ?? "") && !found.has(item.id)) found.set(item.id, item);
      if (found.size === 20) break;
    }
    return [...found.values()];
  }
};
