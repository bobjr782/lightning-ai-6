"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const enginePath = path.join(__dirname, "..", "public", "image-forge-engine.js");
const engineSource = fs.readFileSync(enginePath, "utf8");

function loadEngine() {
  const drawCalls = [];
  const gradient = { addColorStop() {} };
  const context = {
    clearRect() {},
    fillRect() {},
    save() {},
    restore() {},
    translate() {},
    rotate() {},
    drawImage(...args) { drawCalls.push(args); },
    createLinearGradient() { return gradient; },
    createRadialGradient() { return gradient; }
  };
  const document = {
    createElement(name) {
      assert.equal(name, "canvas");
      return {
        width: 0,
        height: 0,
        getContext() { return context; }
      };
    }
  };
  const window = {};
  vm.runInNewContext(engineSource, { window, document }, { filename: enginePath });
  return { engine: window.ImageForgeEngine, drawCalls };
}

function makeCrop(width, height, stats = {}) {
  return {
    canvas: { width, height },
    stats: {
      foregroundPercent: 34,
      edgeDensity: 18,
      componentCount: 1,
      aspectRatio: width / height,
      dominantHue: 28,
      ...stats
    }
  };
}

test("infers portrait, landscape, product and balanced layouts", () => {
  const { engine } = loadEngine();
  assert.equal(engine.inferSceneLayout("portrait of a fox in a snowy forest", "auto").mode, "portrait");
  assert.equal(engine.inferSceneLayout("red fox in a snowy forest", "auto").mode, "landscape");
  assert.equal(engine.inferSceneLayout("studio product photo of a wristwatch", "auto").mode, "product");
  assert.equal(engine.inferSceneLayout("a red ball on a table", "auto").mode, "balanced");
});

test("manual layout overrides prompt inference", () => {
  const { engine } = loadEngine();
  const result = engine.inferSceneLayout("portrait of a fox", "product");
  assert.equal(result.mode, "product");
  assert.match(result.reason, /manually/i);
});

test("composes a prompt-aware landscape and reports selected cut-outs", () => {
  const { engine, drawCalls } = loadEngine();
  const result = engine.composeScene([
    makeCrop(120, 80, { aspectRatio: 1.5 }),
    makeCrop(220, 100, { aspectRatio: 2.2, dominantHue: 42 }),
    makeCrop(90, 130, { aspectRatio: 0.69 })
  ], { prompt: "fox in a snowy forest", width: 1024, height: 1024, maxObjects: 6 });

  assert.equal(result.layout, "landscape");
  assert.equal(result.width, 1024);
  assert.equal(result.height, 1024);
  assert.equal(result.selectedCount, 3);
  assert.equal(result.background, "gradient");
  assert.ok(drawCalls.length >= 3);
});

test("composes portrait with a transparent background", () => {
  const { engine } = loadEngine();
  const result = engine.composeScene([
    makeCrop(100, 160, { aspectRatio: 0.625 })
  ], { prompt: "portrait of a person", background: "transparent" });

  assert.equal(result.layout, "portrait");
  assert.equal(result.background, "transparent");
  assert.equal(result.selectedCount, 1);
});

test("rejects empty, invalid and oversized crop collections", () => {
  const { engine } = loadEngine();
  assert.throws(() => engine.composeScene([], {}), /Analyse at least one/);
  assert.throws(() => engine.composeScene([{}], {}), /No valid extracted cut-outs/);
  assert.throws(() => engine.composeScene(Array.from({ length: 21 }, () => makeCrop(20, 20)), {}), /no more than 20/);
});

test("segments a synthetic coloured subject from a flat HSV background", () => {
  const { engine } = loadEngine();
  const width = 64, height = 64;
  const pixels = new Uint8ClampedArray(width * height * 4);
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      const offset = (y * width + x) * 4;
      const subject = x >= 20 && x <= 43 && y >= 18 && y <= 45;
      pixels[offset] = subject ? 220 : 30;
      pixels[offset + 1] = subject ? 30 : 80;
      pixels[offset + 2] = subject ? 30 : 180;
      pixels[offset + 3] = 255;
    }
  }
  const result = engine.segmentPixels(pixels, width, height);
  assert.equal(result.stats.componentCount, 1);
  assert.ok(result.stats.foregroundPercent > 10 && result.stats.foregroundPercent < 20);
  assert.equal(result.stats.dominantHue, 0);
});


test("extracts prompt colour hints and ranks matching cut-outs higher", () => {
  const { engine } = loadEngine();
  assert.deepEqual(Array.from(engine.inferPromptHues("a crimson fox beside a blue lake")), [0, 215]);
  const result = engine.composeScene([
    makeCrop(100, 100, { dominantHue: 220 }),
    makeCrop(100, 100, { dominantHue: 2 })
  ], { prompt: "a red subject", maxObjects: 2 });
  assert.equal(result.promptColourHints.length, 1);
  assert.equal(result.promptColourHints[0], 0);
  assert.equal(result.selected[0].colourMatch, 1);
  assert.ok(result.selected[0].score > result.selected[1].score);
});

test("rejects oversized image dimensions before canvas analysis", () => {
  const { engine } = loadEngine();
  assert.equal(engine.validateImageDimensions(4096, 4096).valid, false);
  assert.equal(engine.validateImageDimensions(4000, 4000).valid, true);
  assert.equal(engine.validateImageDimensions(9000, 100).valid, false);
  assert.equal(engine.validateImageDimensions(0, 100).valid, false);
  assert.equal(engine.validateImageDimensions(NaN, 100).valid, false);
});
