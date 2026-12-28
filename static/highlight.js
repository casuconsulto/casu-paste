// self-hosted syntax highlighting, no cdn. tokenizes keywords,
// strings, comments, numbers over the escaped text content and
// rebuilds with spans. unknown/plain languages untouched.
(function () {
  var el = document.getElementById("code");
  if (!el) return;
  var lang = el.getAttribute("data-language");
  if (!lang || lang === "text" || lang === "markdown") return;
  var KW = {
    javascript: "const let var function return if else for while class import from export new await async typeof",
    typescript: "const let var function return if else for while class import from export new await async interface type enum",
    python: "def return if elif else for while class import from as with lambda None True False pass raise try except",
    ruby: "def end if elsif else unless class module require return yield begin rescue nil true false self",
    go: "func return if else for range var const type struct interface package import go defer chan map select switch case",
    rust: "fn let mut return if else for while struct enum impl trait pub use match mod const",
    bash: "if then else fi for while do done case esac function echo export local return",
    sql: "select from where insert into update delete join left right inner outer group by order limit create table",
  };
  var kw = (KW[lang] || "if else for while return function class import").split(" ");
  var src = el.textContent;
  var re = /(\/\/[^\n]*|#[^\n]*|\/\*[\s\S]*?\*\/)|("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|`(?:[^`\\]|\\.)*`)|\b(\d+(?:\.\d+)?)\b|\b([A-Za-z_$][\w$]*)\b/g;
  var out = "", last = 0, m;
  function esc(s) { return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;"); }
  while ((m = re.exec(src))) {
    out += esc(src.slice(last, m.index));
    if (m[1]) out += '<span class="tok-c">' + esc(m[1]) + "</span>";
    else if (m[2]) out += '<span class="tok-s">' + esc(m[2]) + "</span>";
    else if (m[3]) out += '<span class="tok-n">' + esc(m[3]) + "</span>";
    else if (kw.indexOf(m[4]) >= 0) out += '<span class="tok-k">' + esc(m[4]) + "</span>";
    else out += esc(m[4]);
    last = m.index + m[0].length;
  }
  out += esc(src.slice(last));
  el.innerHTML = out;
})();
