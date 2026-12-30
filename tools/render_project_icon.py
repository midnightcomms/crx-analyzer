"""Render the project's local SVG into Chrome PNG icons, without a network.

Development-only: uses installed librsvg/Cairo through their stable C APIs.
The extension and installer consume the generated assets directly.
"""
from pathlib import Path
import ctypes as C,ctypes.util
ROOT=Path(__file__).resolve().parents[1]
def main():
 rsvg=C.CDLL(ctypes.util.find_library('rsvg-2'));cairo=C.CDLL(ctypes.util.find_library('cairo'));gobject=C.CDLL(ctypes.util.find_library('gobject-2.0'))
 rsvg.rsvg_handle_new_from_data.argtypes=[C.c_char_p,C.c_size_t,C.c_void_p];rsvg.rsvg_handle_new_from_data.restype=C.c_void_p
 class Rectangle(C.Structure):_fields_=[('x',C.c_double),('y',C.c_double),('width',C.c_double),('height',C.c_double)]
 rsvg.rsvg_handle_render_document.argtypes=[C.c_void_p,C.c_void_p,C.POINTER(Rectangle),C.c_void_p];rsvg.rsvg_handle_render_document.restype=C.c_int
 cairo.cairo_image_surface_create.argtypes=[C.c_int,C.c_int,C.c_int];cairo.cairo_image_surface_create.restype=C.c_void_p
 cairo.cairo_create.argtypes=[C.c_void_p];cairo.cairo_create.restype=C.c_void_p
 cairo.cairo_scale.argtypes=[C.c_void_p,C.c_double,C.c_double];cairo.cairo_surface_write_to_png.argtypes=[C.c_void_p,C.c_char_p]
 cairo.cairo_destroy.argtypes=[C.c_void_p];cairo.cairo_surface_destroy.argtypes=[C.c_void_p];gobject.g_object_unref.argtypes=[C.c_void_p]
 folder=ROOT/'extension/icons';data=(folder/'crx-analyzer.svg').read_bytes();handle=rsvg.rsvg_handle_new_from_data(data,len(data),None);assert handle
 try:
  for size in [16,32,48,128,256,512,1024]:
   surface=cairo.cairo_image_surface_create(0,size,size);context=cairo.cairo_create(surface)
   try:
    viewport=Rectangle(0,0,size,size);assert rsvg.rsvg_handle_render_document(handle,context,C.byref(viewport),None)
    assert cairo.cairo_surface_write_to_png(surface,str(folder/f'crx-analyzer-{size}.png').encode())==0
   finally:cairo.cairo_destroy(context);cairo.cairo_surface_destroy(surface)
 finally:gobject.g_object_unref(handle)
if __name__=='__main__':main()
