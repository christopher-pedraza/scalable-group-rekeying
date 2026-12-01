// Saves a drawing as a stand-alone SVG, or as a PNG made from it.

import { button, h, save } from "./dom.js";

const STYLES = [
  "fill", "fill-opacity", "stroke", "stroke-width", "stroke-dasharray",
  "stroke-linecap", "stroke-linejoin", "opacity", "font-family", "font-size",
  "font-weight", "text-anchor", "dominant-baseline", "paint-order", "visibility",
];

// The styles live in the page's stylesheet, so they are written onto each element.
function standalone(svg) {
  const copy = svg.cloneNode(true);
  const from = [svg, ...svg.querySelectorAll("*")];
  const to = [copy, ...copy.querySelectorAll("*")];
  from.forEach((element, i) => {
    const style = getComputedStyle(element);
    for (const name of STYLES) {
      to[i].style.setProperty(name, style.getPropertyValue(name));
    }
  });
  for (const hit of copy.querySelectorAll(".hit")) hit.remove(); // hover targets
  // the whole drawing, not just what is zoomed into
  const box = (svg.dataset.full || svg.getAttribute("viewBox")).split(" ").map(Number);
  const [x, y, width, height] = box;
  copy.setAttribute("viewBox", box.join(" "));
  copy.setAttribute("width", width);
  copy.setAttribute("height", height);
  const background = document.createElementNS(svg.namespaceURI, "rect");
  background.setAttribute("x", x);
  background.setAttribute("y", y);
  background.setAttribute("width", width);
  background.setAttribute("height", height);
  background.setAttribute(
    "fill",
    getComputedStyle(document.body).getPropertyValue("--surface").trim() || "#fff",
  );
  copy.insertBefore(background, copy.firstChild);
  const text = new XMLSerializer().serializeToString(copy);
  return { text, width, height };
}

export function saveSvg(svg, name) {
  save(`${name}.svg`, new Blob([standalone(svg).text], { type: "image/svg+xml" }));
}

export function savePng(svg, name, onError) {
  const { text, width, height } = standalone(svg);
  const scale = Math.min(2, 8000 / Math.max(width, height));
  const url = URL.createObjectURL(new Blob([text], { type: "image/svg+xml" }));
  const image = new Image();
  image.onload = () => {
    const canvas = document.createElement("canvas");
    canvas.width = Math.round(width * scale);
    canvas.height = Math.round(height * scale);
    canvas.getContext("2d").drawImage(image, 0, 0, canvas.width, canvas.height);
    URL.revokeObjectURL(url);
    canvas.toBlob((blob) => {
      if (blob) save(`${name}.png`, blob);
      else onError("the picture is too large for a PNG; save it as SVG");
    });
  };
  image.onerror = () => {
    URL.revokeObjectURL(url);
    onError("the browser could not draw the PNG; save it as SVG");
  };
  image.src = url;
}

// "Save SVG" and "Save PNG" for the drawing that find() returns when clicked.
export function exportButtons(app, find, name) {
  const run = (action) => () => {
    const svg = find();
    if (svg) action(svg, name, (message) => app.toast(message));
    else app.toast("there is no drawing to save");
  };
  return h(
    "span",
    { class: "export" },
    button("Save SVG", run(saveSvg)),
    button("Save PNG", run(savePng)),
  );
}
