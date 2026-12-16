(function (global) {
  "use strict";

  // Guard canvas work against unusually large source images.
  // This runs after decode, so it limits analysis memory rather than network/decode cost.
  function validateImageDimensions(width, height) {
    var w = Number(width), h = Number(height);
    if (!Number.isFinite(w) || !Number.isFinite(h) || w < 1 || h < 1) return { valid: false, reason: "Image dimensions are invalid" };
    if (w > 8192 || h > 8192) return { valid: false, reason: "Image exceeds the 8192-pixel side limit" };
    if (w * h > 16000000) return { valid: false, reason: "Image exceeds the 16-megapixel analysis limit" };
    return { valid: true, pixels: w * h };
  }
  function rgbToHsv(r, g, b) {
    r /= 255; g /= 255; b /= 255;
    var max = Math.max(r, g, b), min = Math.min(r, g, b), delta = max - min;
    var h = 0;
    if (delta) {
      if (max === r) h = 60 * (((g - b) / delta) % 6);
      else if (max === g) h = 60 * ((b - r) / delta + 2);
      else h = 60 * ((r - g) / delta + 4);
    }
    if (h < 0) h += 360;
    return [h, max ? delta / max : 0, max];
  }

  function circularHueDistance(a, b) {
    var d = Math.abs(a - b);
    return Math.min(d, 360 - d) / 180;
  }

  function segmentPixels(imageData, width, height, options) {
    options = options || {};
    var data = imageData && imageData.data ? imageData.data : imageData;
    if (!data || !Number.isInteger(width) || !Number.isInteger(height) || width < 8 || height < 8 || data.length !== width * height * 4) {
      throw new Error("Invalid image pixels");
    }
    var total = width * height;
    if (total > 262144) throw new Error("Analysis image is too large");

    var hue = new Float32Array(total), saturation = new Float32Array(total), value = new Float32Array(total);
    var luminance = new Float32Array(total), edge = new Uint8Array(total);
    for (var p = 0, q = 0; p < total; p++, q += 4) {
      var hsv = rgbToHsv(data[q], data[q + 1], data[q + 2]);
      hue[p] = hsv[0]; saturation[p] = hsv[1]; value[p] = hsv[2];
      luminance[p] = data[q] * 0.2126 + data[q + 1] * 0.7152 + data[q + 2] * 0.0722;
    }

    // Sobel edges stop colour similarity from washing across strong boundaries.
    for (var y = 1; y < height - 1; y++) {
      for (var x = 1; x < width - 1; x++) {
        var tl = luminance[(y - 1) * width + x - 1], tc = luminance[(y - 1) * width + x], tr = luminance[(y - 1) * width + x + 1];
        var ml = luminance[y * width + x - 1], mr = luminance[y * width + x + 1];
        var bl = luminance[(y + 1) * width + x - 1], bc = luminance[(y + 1) * width + x], br = luminance[(y + 1) * width + x + 1];
        var gx = -tl - 2 * ml - bl + tr + 2 * mr + br;
        var gy = -tl - 2 * tc - tr + bl + 2 * bc + br;
        edge[y * width + x] = Math.min(255, Math.round(Math.hypot(gx, gy) / 4));
      }
    }

    // HSV border groups handle coloured backgrounds and near-grey backgrounds.
    var bins = new Map();
    function addBorderPixel(p) {
      var q = p * 4;
      if (data[q + 3] < 24) return;
      var hBin = saturation[p] < 0.12 ? 24 : Math.floor(hue[p] / 15);
      var sBin = Math.min(3, Math.floor(saturation[p] * 4));
      var vBin = Math.min(3, Math.floor(value[p] * 4));
      var key = hBin + ":" + sBin + ":" + vBin;
      var bin = bins.get(key);
      if (!bin) { bin = { count: 0, sin: 0, cos: 0, saturation: 0, value: 0 }; bins.set(key, bin); }
      var radians = hue[p] * Math.PI / 180;
      bin.count++;
      bin.sin += Math.sin(radians);
      bin.cos += Math.cos(radians);
      bin.saturation += saturation[p];
      bin.value += value[p];
    }
    for (var bx = 0; bx < width; bx++) { addBorderPixel(bx); addBorderPixel((height - 1) * width + bx); }
    for (var by = 1; by < height - 1; by++) { addBorderPixel(by * width); addBorderPixel(by * width + width - 1); }
    if (!bins.size) throw new Error("No usable border colours");

    var palette = Array.from(bins.values()).sort(function (a, b) { return b.count - a.count; }).slice(0, 12).map(function (bin) {
      var h = Math.atan2(bin.sin, bin.cos) * 180 / Math.PI;
      if (h < 0) h += 360;
      return { h: h, s: bin.saturation / bin.count, v: bin.value / bin.count, count: bin.count };
    });

    var threshold = Number.isFinite(options.colorThreshold) ? options.colorThreshold : 0.17;
    var edgeThreshold = Number.isFinite(options.edgeThreshold) ? options.edgeThreshold : 42;
    var distanceCache = new Float32Array(total);
    function backgroundDistance(p) {
      var q = p * 4;
      if (data[q + 3] < 24) return 0;
      var best = Infinity;
      for (var k = 0; k < palette.length; k++) {
        var c = palette[k];
        var hWeight = Math.min(saturation[p], c.s);
        var dh = circularHueDistance(hue[p], c.h) * hWeight * 1.25;
        var ds = (saturation[p] - c.s) * 0.85;
        var dv = (value[p] - c.v) * 0.8;
        var d = dh * dh + ds * ds + dv * dv;
        if (d < best) best = d;
      }
      return best;
    }
    function isBackground(p) {
      var d = distanceCache[p];
      if (d < 0) { d = backgroundDistance(p); distanceCache[p] = d; }
      // Strong edges block weak matches; very close colour matches still pass.
      return d <= threshold && (edge[p] < edgeThreshold || d <= threshold * 0.22);
    }
    distanceCache.fill(-1);

    var background = new Uint8Array(total), queue = new Int32Array(total);
    var head = 0, tail = 0, matchingEdges = 0;
    function seed(p) { if (!background[p] && isBackground(p)) { background[p] = 1; queue[tail++] = p; matchingEdges++; } }
    for (var sx = 0; sx < width; sx++) { seed(sx); seed((height - 1) * width + sx); }
    for (var sy = 1; sy < height - 1; sy++) { seed(sy * width); seed(sy * width + width - 1); }
    var borderCount = width * 2 + Math.max(0, height - 2) * 2;
    if (matchingEdges < borderCount * 0.08) throw new Error("Could not identify a consistent background around the image edge");
    while (head < tail) {
      var current = queue[head++], cx = current % width, cy = (current / width) | 0;
      for (var dy = -1; dy <= 1; dy++) for (var dx = -1; dx <= 1; dx++) {
        if (!dx && !dy) continue;
        var nx = cx + dx, ny = cy + dy;
        if (nx < 0 || ny < 0 || nx >= width || ny >= height) continue;
        var next = ny * width + nx;
        if (!background[next] && isBackground(next)) { background[next] = 1; queue[tail++] = next; }
      }
    }

    // Connected-component labels keep the main subject and meaningful islands.
    var seen = new Uint8Array(total), labels = new Int32Array(total), stack = new Int32Array(total), components = [];
    for (var start = 0; start < total; start++) {
      if (background[start] || seen[start] || data[start * 4 + 3] < 24) continue;
      var componentId = components.length + 1, count = 0, minX = width, minY = height, maxX = -1, maxY = -1;
      var sp = 0; stack[sp++] = start; seen[start] = 1;
      while (sp) {
        var z = stack[--sp], zx = z % width, zy = (z / width) | 0;
        labels[z] = componentId; count++;
        if (zx < minX) minX = zx; if (zx > maxX) maxX = zx;
        if (zy < minY) minY = zy; if (zy > maxY) maxY = zy;
        for (var ddy = -1; ddy <= 1; ddy++) for (var ddx = -1; ddx <= 1; ddx++) {
          if (!ddx && !ddy) continue;
          var nnx = zx + ddx, nny = zy + ddy;
          if (nnx < 0 || nny < 0 || nnx >= width || nny >= height) continue;
          var ni = nny * width + nnx;
          if (!background[ni] && !seen[ni] && data[ni * 4 + 3] >= 24) { seen[ni] = 1; stack[sp++] = ni; }
        }
      }
      components.push({ id: componentId, count: count, minX: minX, minY: minY, maxX: maxX, maxY: maxY });
    }
    components.sort(function (a, b) { return b.count - a.count; });
    if (!components.length) throw new Error("No foreground object was detected");
    var largest = components[0].count;
    if (largest < total * 0.025) throw new Error("Detected object is too small");
    var keepIds = new Set();
    components.forEach(function (part, index) { if (index === 0 || part.count >= Math.max(8, largest * 0.003)) keepIds.add(part.id); });

    var keep = new Uint8Array(total), foreground = 0, minKeepX = width, minKeepY = height, maxKeepX = -1, maxKeepY = -1, edgeForeground = 0;
    var hueSin = 0, hueCos = 0, satSum = 0, edgeCount = 0, keptComponents = 0;
    for (var ci = 0; ci < components.length; ci++) if (keepIds.has(components[ci].id)) keptComponents++;
    for (var py = 0; py < height; py++) for (var px = 0; px < width; px++) {
      var index = py * width + px;
      if (!keepIds.has(labels[index])) continue;
      keep[index] = 1; foreground++;
      if (px < minKeepX) minKeepX = px; if (px > maxKeepX) maxKeepX = px;
      if (py < minKeepY) minKeepY = py; if (py > maxKeepY) maxKeepY = py;
      if (px === 0 || py === 0 || px === width - 1 || py === height - 1) edgeForeground++;
      if (saturation[index] > 0.08) { var hr = hue[index] * Math.PI / 180; hueSin += Math.sin(hr); hueCos += Math.cos(hr); }
      satSum += saturation[index];
      if (edge[index] >= edgeThreshold) edgeCount++;
    }
    if (foreground < total * 0.025) throw new Error("Foreground mask was too weak");
    if (edgeForeground) throw new Error("The detected object touches the image edge");
    var boxWidth = maxKeepX - minKeepX + 1, boxHeight = maxKeepY - minKeepY + 1;
    if (boxWidth < width * 0.07 || boxHeight < height * 0.07) throw new Error("Detected object is too small");
    var dominantHue = hueSin === 0 && hueCos === 0 ? null : (Math.atan2(hueSin, hueCos) * 180 / Math.PI + 360) % 360;
    return {
      mask: keep,
      background: background,
      width: width,
      height: height,
      bounds: { left: minKeepX, top: minKeepY, right: maxKeepX + 1, bottom: maxKeepY + 1 },
      stats: {
        foregroundPercent: foreground / total * 100,
        dominantHue: dominantHue === null ? null : Math.round(dominantHue),
        averageSaturation: satSum / foreground,
        edgeDensity: edgeCount / foreground * 100,
        componentCount: keptComponents,
        aspectRatio: boxWidth / boxHeight,
        paletteGroups: palette.length
      }
    };
  }

  function analyzeImageElement(img, options) {
    options = options || {};
    var w = img && (img.naturalWidth || img.width), h = img && (img.naturalHeight || img.height);
    if (!w || !h || w * h > 12000000) throw new Error("Image is too large or has no dimensions");
    var sampleSize = Math.max(96, Math.min(384, Number(options.sampleSize) || 256));
    var scale = Math.min(1, sampleSize / Math.max(w, h));
    var sw = Math.max(1, Math.round(w * scale)), sh = Math.max(1, Math.round(h * scale));
    var sample = document.createElement("canvas"); sample.width = sw; sample.height = sh;
    var sampleContext = sample.getContext("2d", { willReadFrequently: true });
    if (!sampleContext) throw new Error("Canvas processing is unavailable");
    sampleContext.drawImage(img, 0, 0, sw, sh);
    var pixels = sampleContext.getImageData(0, 0, sw, sh);
    var result = segmentPixels(pixels, sw, sh, options);
    var pad = Math.max(2, Math.round(Math.max(result.bounds.right - result.bounds.left, result.bounds.bottom - result.bounds.top) * 0.018));
    var cropLeft = Math.max(0, result.bounds.left - pad), cropTop = Math.max(0, result.bounds.top - pad);
    var cropRight = Math.min(sw, result.bounds.right + pad), cropBottom = Math.min(sh, result.bounds.bottom + pad);
    var left = Math.floor(cropLeft / sw * w), top = Math.floor(cropTop / sh * h);
    var right = Math.min(w, Math.ceil(cropRight / sw * w)), bottom = Math.min(h, Math.ceil(cropBottom / sh * h));
    var cropWidth = right - left, cropHeight = bottom - top;
    var outputScale = Math.min(1, 1024 / Math.max(cropWidth, cropHeight));
    var output = document.createElement("canvas");
    output.width = Math.max(1, Math.round(cropWidth * outputScale));
    output.height = Math.max(1, Math.round(cropHeight * outputScale));
    if (!output.width || !output.height) throw new Error("Invalid crop bounds");
    var context = output.getContext("2d", { willReadFrequently: true });
    context.drawImage(img, left, top, cropWidth, cropHeight, 0, 0, output.width, output.height);
    var outPixels = context.getImageData(0, 0, output.width, output.height), out = outPixels.data;
    for (var oy = 0; oy < output.height; oy++) for (var ox = 0; ox < output.width; ox++) {
      var sourceX = left + (ox + 0.5) / output.width * cropWidth;
      var sourceY = top + (oy + 0.5) / output.height * cropHeight;
      var sx = Math.min(sw - 1, Math.max(0, Math.floor(sourceX / w * sw)));
      var sy = Math.min(sh - 1, Math.max(0, Math.floor(sourceY / h * sh)));
      var p = sy * sw + sx, at = (oy * output.width + ox) * 4;
      if (!result.mask[p]) { out[at + 3] = 0; continue; }
      var nearBackground = false;
      for (var dy = -1; dy <= 1 && !nearBackground; dy++) for (var dx = -1; dx <= 1; dx++) {
        var nx = sx + dx, ny = sy + dy;
        if (nx >= 0 && ny >= 0 && nx < sw && ny < sh && result.background[ny * sw + nx]) { nearBackground = true; break; }
      }
      if (nearBackground) out[at + 3] = Math.min(out[at + 3], 220);
    }
    context.putImageData(outPixels, 0, 0);
    return { canvas: output, stats: result.stats, bounds: result.bounds, sampleSize: sw + "×" + sh, outputSize: output.width + "×" + output.height };
  }


  function inferSceneLayout(prompt, requested) {
    var chosen = String(requested || "auto").toLowerCase();
    var allowed = ["balanced", "landscape", "portrait", "product"];
    if (allowed.indexOf(chosen) >= 0) {
      return { mode: chosen, reason: "Layout selected manually." };
    }

    var text = String(prompt || "").toLowerCase();
    if (/\b(portrait|headshot|close[- ]?up|face|person|people|character|woman|man|boy|girl)\b/.test(text)) {
      return { mode: "portrait", reason: "Portrait layout inferred from the prompt." };
    }
    if (/\b(product|packshot|catalog|catalogue|product photo|studio product|on white background|isolated object)\b/.test(text)) {
      return { mode: "product", reason: "Product layout inferred from the prompt." };
    }
    if (/\b(landscape|scenery|forest|woods|beach|ocean|underwater|mountain|mountains|cityscape|skyline|desert|valley|waterfall|sunset|sunrise|galaxy|space scene|meadow|field|lake|reef)\b/.test(text)) {
      return { mode: "landscape", reason: "Landscape layout inferred from the prompt." };
    }
    return { mode: "balanced", reason: "Balanced layout used because the prompt does not specify a scene type." };
  }

  function inferPromptHues(prompt) {
    var text = String(prompt || "").toLowerCase();
    var colours = [
      ["red", 0], ["crimson", 0], ["scarlet", 5], ["orange", 30],
      ["amber", 42], ["gold", 48], ["yellow", 55], ["lime", 85],
      ["green", 120], ["emerald", 145], ["mint", 155], ["teal", 175],
      ["cyan", 190], ["turquoise", 180], ["blue", 215], ["navy", 225],
      ["indigo", 250], ["violet", 270], ["purple", 280],
      ["magenta", 300], ["pink", 330], ["rose", 345]
    ];
    var found = [];
    colours.forEach(function (entry) {
      if (new RegExp("\\b" + entry[0] + "\\b").test(text)) found.push(entry[1]);
    });
    return found.filter(function (h, index) { return found.indexOf(h) === index; }).slice(0, 3);
  }

  function composeScene(crops, options) {
    options = options || {};
    if (!Array.isArray(crops) || !crops.length) throw new Error("Analyse at least one reference image before composing");
    if (crops.length > 20) throw new Error("Image Forge accepts no more than 20 cut-outs at once");

    var width = Math.max(256, Math.min(1536, Math.round(Number(options.width) || 1024)));
    var height = Math.max(256, Math.min(1536, Math.round(Number(options.height) || 1024)));
    var maxObjects = Math.max(1, Math.min(8, Math.round(Number(options.maxObjects) || 6)));
    var layout = inferSceneLayout(options.prompt, options.layout);
    var promptHues = inferPromptHues(options.prompt);
    var shapeTarget = layout.mode === "portrait" ? 0.72 : layout.mode === "landscape" ? 1.65 : 1;
    var candidates = crops.map(function (item, index) {
      var canvas = item && item.canvas;
      if (!canvas || !Number.isFinite(canvas.width) || !Number.isFinite(canvas.height) || canvas.width < 1 || canvas.height < 1) return null;
      var stats = item.stats || {};
      var area = Number.isFinite(stats.foregroundPercent) ? Math.max(0, Math.min(100, stats.foregroundPercent)) / 100 : 0.3;
      var edge = Number.isFinite(stats.edgeDensity) ? Math.max(0, Math.min(100, stats.edgeDensity)) / 100 : 0.15;
      var components = Number.isFinite(stats.componentCount) ? Math.max(1, stats.componentCount) : 1;
      var areaScore = 1 - Math.min(1, Math.abs(area - 0.32) / 0.68);
      var edgeScore = 1 - Math.min(1, Math.abs(edge - 0.18) / 0.82);
      var componentScore = Math.max(0.25, 1 - (components - 1) * 0.12);
      var baseScore = areaScore * 0.55 + edgeScore * 0.25 + componentScore * 0.2;
      var ratio = Number.isFinite(stats.aspectRatio) && stats.aspectRatio > 0 ? stats.aspectRatio : canvas.width / canvas.height;
      var shapeDistance = Math.abs(Math.log(Math.max(0.05, ratio) / shapeTarget));
      var shapeScore = 1 - Math.min(1, shapeDistance / 1.7);
      var dominantHue = stats.dominantHue === null || stats.dominantHue === undefined ? NaN : Number(stats.dominantHue);
      var colourScore = 0.5;
      if (promptHues.length && Number.isFinite(dominantHue)) {
        var nearestHueDistance = Math.min.apply(null, promptHues.map(function (targetHue) {
          return circularHueDistance(((dominantHue % 360) + 360) % 360, targetHue);
        }));
        colourScore = 1 - Math.min(1, nearestHueDistance / 0.5);
      }
      var score = layout.mode === "balanced"
        ? (baseScore * (promptHues.length ? 0.8 : 1) + (promptHues.length ? colourScore * 0.2 : 0))
        : baseScore * (promptHues.length ? 0.67 : 0.82) + shapeScore * 0.18 + (promptHues.length ? colourScore * 0.15 : 0);
      return {
        canvas: canvas,
        stats: stats,
        title: String(item.title || ("Reference " + (index + 1))).slice(0, 180),
        url: String(item.url || ""),
        score: score,
        colourScore: colourScore,
        aspectRatio: ratio,
        index: index
      };
    }).filter(Boolean);
    if (!candidates.length) throw new Error("No valid extracted cut-outs are available");

    candidates.sort(function (a, b) { return b.score - a.score; });
    var selected = candidates.slice(0, maxObjects);
    var hueSin = 0, hueCos = 0, hueWeight = 0;
    selected.forEach(function (item) {
      var hueValue = item.stats.dominantHue;
      if (hueValue === null || hueValue === undefined) return;
      var hue = Number(hueValue);
      if (!Number.isFinite(hue)) return;
      var weight = Math.max(0.1, item.score);
      var radians = hue * Math.PI / 180;
      hueSin += Math.sin(radians) * weight;
      hueCos += Math.cos(radians) * weight;
      hueWeight += weight;
    });
    var hue = hueWeight ? (Math.atan2(hueSin, hueCos) * 180 / Math.PI + 360) % 360 : 210;

    var output = document.createElement("canvas");
    output.width = width;
    output.height = height;
    var context = output.getContext("2d");
    if (!context) throw new Error("Canvas composition is unavailable");
    context.clearRect(0, 0, width, height);
    context.imageSmoothingEnabled = true;
    context.imageSmoothingQuality = "high";

    if (options.background !== "transparent") {
      var background = context.createLinearGradient(0, 0, width, height);
      background.addColorStop(0, "hsl(" + hue + ", 34%, 19%)");
      background.addColorStop(0.55, "hsl(" + ((hue + 24) % 360) + ", 30%, 12%)");
      background.addColorStop(1, "hsl(" + ((hue + 58) % 360) + ", 26%, 8%)");
      context.fillStyle = background;
      context.fillRect(0, 0, width, height);
      var glow = context.createRadialGradient(width * 0.5, height * 0.46, 0, width * 0.5, height * 0.46, Math.max(width, height) * 0.68);
      glow.addColorStop(0, "hsla(" + hue + ", 70%, 58%, 0.22)");
      glow.addColorStop(1, "hsla(" + hue + ", 55%, 18%, 0)");
      context.fillStyle = glow;
      context.fillRect(0, 0, width, height);
      if (layout.mode === "landscape") {
        var horizon = context.createLinearGradient(0, height * 0.42, 0, height);
        horizon.addColorStop(0, "rgba(0,0,0,0)");
        horizon.addColorStop(1, "rgba(0,0,0,0.28)");
        context.fillStyle = horizon;
        context.fillRect(0, height * 0.42, width, height * 0.58);
      }
    }

    var balancedSlots = [
      { x: 0.18, y: 0.31, size: 0.29, angle: -0.10 },
      { x: 0.82, y: 0.30, size: 0.29, angle: 0.10 },
      { x: 0.19, y: 0.80, size: 0.25, angle: 0.07 },
      { x: 0.82, y: 0.80, size: 0.25, angle: -0.07 },
      { x: 0.50, y: 0.14, size: 0.21, angle: 0.035 },
      { x: 0.08, y: 0.57, size: 0.18, angle: -0.04 },
      { x: 0.92, y: 0.57, size: 0.18, angle: 0.04 }
    ];
    var landscapeSlots = [
      { x: 0.16, y: 0.73, size: 0.24, angle: -0.035 },
      { x: 0.84, y: 0.73, size: 0.24, angle: 0.035 },
      { x: 0.34, y: 0.89, size: 0.19, angle: 0.02 },
      { x: 0.66, y: 0.89, size: 0.19, angle: -0.02 },
      { x: 0.15, y: 0.38, size: 0.20, angle: -0.025 },
      { x: 0.85, y: 0.38, size: 0.20, angle: 0.025 },
      { x: 0.50, y: 0.18, size: 0.18, angle: 0 }
    ];
    var portraitSlots = [
      { x: 0.15, y: 0.54, size: 0.20, angle: -0.04 },
      { x: 0.85, y: 0.54, size: 0.20, angle: 0.04 },
      { x: 0.20, y: 0.86, size: 0.18, angle: 0.025 },
      { x: 0.80, y: 0.86, size: 0.18, angle: -0.025 },
      { x: 0.50, y: 0.13, size: 0.17, angle: 0 }
    ];
    var productSlots = [
      { x: 0.19, y: 0.80, size: 0.19, angle: 0 },
      { x: 0.81, y: 0.80, size: 0.19, angle: 0 },
      { x: 0.19, y: 0.20, size: 0.16, angle: 0 },
      { x: 0.81, y: 0.20, size: 0.16, angle: 0 },
      { x: 0.50, y: 0.90, size: 0.15, angle: 0 },
      { x: 0.50, y: 0.12, size: 0.15, angle: 0 }
    ];

    function drawEntry(entry, slot, hero) {
      var source = entry.canvas;
      var maxWidth = width * slot.size;
      var maxHeight = height * slot.size;
      var scale = Math.min(maxWidth / source.width, maxHeight / source.height);
      var drawWidth = source.width * scale;
      var drawHeight = source.height * scale;
      context.save();
      context.translate(width * slot.x, height * slot.y);
      context.rotate(slot.angle || 0);
      context.globalAlpha = Number.isFinite(slot.opacity) ? slot.opacity : (hero ? 1 : 0.92);
      context.shadowColor = "rgba(0,0,0," + (hero ? "0.42" : "0.30") + ")";
      context.shadowBlur = slot.shadow === false ? 0 : (hero ? 30 : 18);
      context.shadowOffsetY = slot.shadow === false ? 0 : (hero ? 16 : 9);
      context.drawImage(source, -drawWidth / 2, -drawHeight / 2, drawWidth, drawHeight);
      context.restore();
    }

    var supporting = selected.slice(1);
    var slots = balancedSlots;
    var heroSlot = { x: 0.5, y: 0.57, size: 0.66, angle: 0 };
    if (layout.mode === "landscape") {
      slots = landscapeSlots;
      heroSlot = { x: 0.5, y: 0.67, size: 0.55, angle: 0 };
      var backdropIndex = supporting.findIndex(function (item) { return item.aspectRatio >= 1.3; });
      if (backdropIndex >= 0) {
        var backdrop = supporting.splice(backdropIndex, 1)[0];
        drawEntry(backdrop, { x: 0.5, y: 0.36, size: 0.64, angle: 0, opacity: 0.58, shadow: false }, false);
      }
    } else if (layout.mode === "portrait") {
      slots = portraitSlots;
      heroSlot = { x: 0.5, y: 0.55, size: 0.72, angle: 0 };
    } else if (layout.mode === "product") {
      slots = productSlots;
      heroSlot = { x: 0.5, y: 0.50, size: 0.64, angle: 0 };
    }

    // Supporting objects are placed first so the selected focal cut-out remains clear.
    supporting.forEach(function (entry, index) {
      drawEntry(entry, slots[index % slots.length], false);
    });
    drawEntry(selected[0], heroSlot, true);

    return {
      canvas: output,
      width: width,
      height: height,
      availableCount: candidates.length,
      selectedCount: selected.length,
      background: options.background === "transparent" ? "transparent" : "gradient",
      layout: layout.mode,
      layoutReason: layout.reason,
      promptColourHints: promptHues,
      selected: selected.map(function (item) {
        return { title: item.title, url: item.url, score: Math.round(item.score * 100) / 100, colourMatch: Math.round(item.colourScore * 100) / 100, aspectRatio: Math.round(item.aspectRatio * 100) / 100 };
      })
    };
  }

  global.ImageForgeEngine = Object.freeze({
    version: "0.5.0-prompt-colour-ranking",
    validateImageDimensions: validateImageDimensions,
    rgbToHsv: rgbToHsv,
    segmentPixels: segmentPixels,
    analyzeImageElement: analyzeImageElement,
    inferSceneLayout: inferSceneLayout,
    inferPromptHues: inferPromptHues,
    composeScene: composeScene
  });
})(window);
