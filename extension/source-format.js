// Display-only formatting. Archive text is never evaluated or written back.
(() => {
  "use strict";

  const options = {
    indent_size: 2,
    indent_char: " ",
    preserve_newlines: true,
    max_preserve_newlines: 2,
    wrap_line_length: 120,
    end_with_newline: false
  };

  function format(text, language) {
    if (language === "js" || language === "json") {
      if (typeof window.js_beautify !== "function") throw new Error("JavaScript formatter is unavailable.");
      return window.js_beautify(text, options);
    }
    if (language === "css") {
      if (typeof window.css_beautify !== "function") throw new Error("CSS formatter is unavailable.");
      return window.css_beautify(text, options);
    }
    if (language === "html") {
      if (typeof window.html_beautify !== "function") throw new Error("Markup formatter is unavailable.");
      return window.html_beautify(text, { ...options, indent_inner_html: true, indent_scripts: "normal" });
    }
    return text;
  }

  window.SourceFormatter = Object.freeze({ format });
})();
