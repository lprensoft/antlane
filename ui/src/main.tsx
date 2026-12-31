/// <reference types="vite/client" />
import React from "react";
import ReactDOM from "react-dom/client";
import App from "./App";
import "./styles.css";
import "./atelier.css";
import "./spring.css";
import "./eve.css";

window.addEventListener(
  "contextmenu",
  (event) => {
    event.preventDefault();
  },
  true,
);

window.addEventListener(
  "dragover",
  (event) => {
    event.preventDefault();
  },
  true,
);

window.addEventListener(
  "drop",
  (event) => {
    event.preventDefault();
  },
  true,
);

const NON_TEXT_INPUT_TYPES = new Set([
  "button",
  "checkbox",
  "color",
  "file",
  "hidden",
  "image",
  "radio",
  "range",
  "reset",
  "submit",
]);

function isEditableTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) {
    return false;
  }
  if (target.isContentEditable) {
    return true;
  }
  if (target instanceof HTMLTextAreaElement) {
    return true;
  }
  if (target instanceof HTMLInputElement) {
    return !NON_TEXT_INPUT_TYPES.has(target.type.toLowerCase());
  }
  return false;
}

window.addEventListener(
  "keydown",
  (event) => {
    if (
      (event.ctrlKey || event.metaKey) &&
      !event.altKey &&
      !event.shiftKey &&
      event.key.toLowerCase() === "a" &&
      !isEditableTarget(event.target) &&
      !isEditableTarget(document.activeElement)
    ) {
      event.preventDefault();
    }
  },
  true,
);

if (!import.meta.env.DEV) {
  window.addEventListener(
    "keydown",
    (event) => {
      const key = event.key.toLowerCase();
      const ctrlOrMeta = event.ctrlKey || event.metaKey;
      const blocked =
        event.key === "F12" ||
        event.key === "F5" ||
        event.key === "F3" ||
        event.key === "F7" ||
        (ctrlOrMeta &&
          event.shiftKey &&
          (key === "i" || key === "j" || key === "c" || key === "p")) ||
        (ctrlOrMeta &&
          (key === "u" || key === "r" || key === "p" || key === "f" || key === "g")) ||
        (event.altKey && (event.key === "ArrowLeft" || event.key === "ArrowRight"));
      if (blocked) {
        event.preventDefault();
      }
    },
    true,
  );
}

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);
