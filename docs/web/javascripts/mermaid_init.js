/**
 * Mermaid initialization for Material for MkDocs (instant navigation).
 */
// An exact version and its hash: a moved tag or an altered file is not run.
var mermaidLoaded = new Promise(function (resolve, reject) {
    var script = document.createElement("script");
    script.src = "https://unpkg.com/mermaid@10.9.8/dist/mermaid.min.js";
    script.integrity = "sha384-N3QqR/7q+xm3BGX+CBbNI8AUmRRqcsDzToy+0z1NLDI0QmTKW8zvwLvqulJgk3dP";
    script.crossOrigin = "anonymous";
    script.onload = resolve;
    script.onerror = reject;
    document.head.appendChild(script);
});

document$.subscribe(function () {
    mermaidLoaded.then(render);
});

function render() {
    var palette = __md_get("__palette");
    var isDark = palette && palette.color && palette.color.scheme === "slate";

    mermaid.initialize({
        startOnLoad: false,
        theme: isDark ? "dark" : "default",
        themeVariables: {
            fontFamily: "Inter, sans-serif",
            fontSize: "15px",
            primaryColor: isDark ? "#161b22" : "#ffffff",
            primaryTextColor: isDark ? "#f0f6fc" : "#1f2328",
            primaryBorderColor: isDark ? "#22d3ee" : "#0ea5e9",
            lineColor: isDark ? "#8b949e" : "#656d76",
            secondaryColor: isDark ? "#0d1117" : "#f6f8fa",
            tertiaryColor: isDark ? "#161b22" : "#ffffff",
            nodeBorder: isDark ? "#22d3ee" : "#0ea5e9",
            clusterBdrColor: isDark ? "#30363d" : "#d0d7de",
            clusterBgColor: isDark ? "#0d1117" : "#f6f8fa",
            titleColor: isDark ? "#f0f6fc" : "#1f2328"
        },
        securityLevel: "loose",
    });
    mermaid.run({ querySelector: ".nse-mermaid" });
}
