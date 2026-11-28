/// <reference types="vite/client" />
import React from "react";
import ReactDOM from "react-dom/client";
import App from "./App";
import "./styles.css";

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
