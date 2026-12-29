<script lang="ts">
  // Look „Kristall“: ein geschliffener Stein, der sich im Licht dreht. Beim Prüfen strömen die Dateien
  // ungeordnet hinein und treten als Farbfächer wieder aus, ein Strahl je Ordner. Die Flächen füllen
  // sich mit dem Fortschritt von unten nach oben.
  import { onMount } from 'svelte'
  import { bands, fitCanvas, loop, readColors, seeded, type Band, type Colors, type SceneProps } from './scene'

  let { mode, progress = 0, segments = [], segmentIndex = 0, threats = 0, pulse = 0, labels = [] }: SceneProps = $props()

  type V = [number, number, number]
  type RGB = [number, number, number]
  const TAU = Math.PI * 2
  const TILT = 0.36
  const RAYS = 7

  // Schliff: Tafel, Krone, Rundiste, Pavillon, Spitze
  const N = 8
  const ring = (y: number, rad: number, half: number): V[] =>
    Array.from({ length: N }, (_, k) => [Math.cos(((k + half) / N) * TAU) * rad, y, Math.sin(((k + half) / N) * TAU) * rad])
  const T = ring(0.6, 0.56, 0)
  const C = ring(0.42, 0.85, 0.5)
  const G = ring(0.17, 1, 0)
  const P = ring(-0.45, 0.61, 0.5)
  const verts: V[] = [...T, ...C, ...G, ...P, [0, -1.14, 0]]
  const [iT, iC, iG, iP, tip] = [0, N, 2 * N, 3 * N, 4 * N]
  const faces: number[][] = [Array.from({ length: N }, (_, k) => iT + k)]
  for (let k = 0; k < N; k++) {
    const n = (k + 1) % N
    const p = (k + N - 1) % N
    faces.push(
      [iT + k, iT + n, iC + k], [iT + k, iC + p, iC + k],
      [iC + k, iG + k, iG + n], [iC + p, iC + k, iG + k],
      [iG + k, iG + n, iP + k], [iP + p, iP + k, iG + k],
      [iP + p, iP + k, tip],
    )
  }
  const normals = faces.map((f): V => {
    const [a, b, c] = [verts[f[0]], verts[f[1]], verts[f[2]]]
    const u = [b[0] - a[0], b[1] - a[1], b[2] - a[2]]
    const v = [c[0] - a[0], c[1] - a[1], c[2] - a[2]]
    let n: V = [u[1] * v[2] - u[2] * v[1], u[2] * v[0] - u[0] * v[2], u[0] * v[1] - u[1] * v[0]]
    const m = f.reduce((s, i) => [s[0] + verts[i][0], s[1] + verts[i][1] + 0.1, s[2] + verts[i][2]], [0, 0, 0])
    const len = Math.hypot(...n) * (n[0] * m[0] + n[1] * m[1] + n[2] * m[2] < 0 ? -1 : 1)
    n = [n[0] / len, n[1] / len, n[2] / len]
    return n
  })
  const heights = faces.map((f) => (f.reduce((s, i) => s + verts[i][1], 0) / f.length + 1.14) / 1.74)

  const unit = (v: V): V => {
    const l = Math.hypot(...v)
    return [v[0] / l, v[1] / l, v[2] / l]
  }
  const KEY = unit([-0.55, 0.75, 0.5])
  const RIM = unit([0.85, -0.15, 0.4])
  const HALF = unit([-0.3, 0.42, 1.15])
  const dot = (a: V, b: V) => a[0] * b[0] + a[1] * b[1] + a[2] * b[2]

  let host: HTMLDivElement
  let canvas: HTMLCanvasElement
  let W = 0
  let H = 0
  let dpr = 1
  let colors: Colors = readColors()
  let files: { x: number; y: number; v: number; s: number }[] = []
  let sparks: { x: number; ray: number; v: number }[] = []
  let clock = 0
  let lastNow = 0
  let pace = 1
  let shown = 0
  let flashAt = -1e9
  let flashRgb: RGB = [255, 255, 255]
  let lastPulse = 0
  let lastThreats = 0
  let lastMode: string | null = null
  let ctl: { kick: () => void; stop: () => void } | null = null
  const inner = (() => {
    const rnd = seeded(11)
    return Array.from({ length: 5 }, (): V => [(rnd() - 0.5) * 0.9, rnd() * 0.6 - 0.35, (rnd() - 0.5) * 0.9])
  })()

  const layout = $derived<Band[]>(bands(segments, labels))
  const rgb = (s: string) => s.split(',').map(Number) as RGB
  const mix = (a: RGB, b: RGB, k: number): RGB => [a[0] + (b[0] - a[0]) * k, a[1] + (b[1] - a[1]) * k, a[2] + (b[2] - a[2]) * k]
  const css = (c: RGB, a = 1) => `rgba(${c[0] | 0},${c[1] | 0},${c[2] | 0},${a})`

  function build() {
    ;({ W, H, dpr } = fitCanvas(host, canvas))
  }

  function draw(now: number, reduced: boolean) {
    const ctx = canvas.getContext('2d')
    if (!ctx || !W) return
    const dt = lastNow ? Math.min(0.05, (now - lastNow) / 1000) : 0
    lastNow = now
    const scanning = mode === 'scanning' || mode === 'paused'
    pace += ((mode === 'paused' ? 0.08 : scanning || mode === 'counting' ? 1.7 : 1) - pace) * 0.04
    clock += dt * pace
    const t = reduced ? 1.1 : clock
    shown += (progress - shown) * (reduced ? 1 : 0.08)
    if (!scanning) shown = 0

    const main = rgb(mode === 'threat' ? colors.threat : mode === 'warn' || mode === 'paused' ? colors.warn : mode === 'setup' ? colors.dot : colors.safe)
    const second = mode === 'safe' || mode === 'scanning' || mode === 'counting' ? rgb(colors.haze) : main
    const white: RGB = [255, 255, 255]
    const deep: RGB = colors.light ? mix(main, white, 0.72) : mix(main, [3, 6, 18], 0.86)
    const small = Math.min(W, H) < 120

    const R = scanning ? Math.min(H * 0.39, W * 0.23) : Math.min(H * 0.44, W * 0.4)
    const cx = scanning ? W * 0.41 : W / 2
    const cy = H / 2 - R * 0.2 + (reduced ? 0 : Math.sin(t * 0.8) * R * 0.025)
    const flash = Math.max(0, 1 - (now - flashAt) / 1300)

    ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
    ctx.globalAlpha = 1
    ctx.clearRect(0, 0, W, H)
    ctx.lineJoin = 'round'

    // Weicher Schein
    const glow = ctx.createRadialGradient(cx, cy, 0, cx, cy, Math.min(R * 1.7, cx, W - cx, cy, H - cy))
    glow.addColorStop(0, css(main, (colors.light ? 0.2 : 0.3) + flash * 0.3))
    glow.addColorStop(0.55, css(second, 0.1))
    glow.addColorStop(1, css(second, 0))
    ctx.fillStyle = glow
    ctx.fillRect(0, 0, W, H)

    // Licht hinein (links) und als Fächer heraus (rechts)
    const enter = { x: cx - R * 0.55, y: cy + R * 0.02 }
    const exit = { x: cx + R * 0.35, y: cy + R * 0.06 }
    const count = scanning && layout.length ? Math.min(RAYS, layout.length) : RAYS
    // Mehr Ordner als Strahlen: das Fenster wandert mit
    const first = scanning ? Math.max(0, Math.min(layout.length - count, (segmentIndex ?? 0) - Math.floor(count / 2))) : 0
    const right = W * (scanning ? 1 : 0.98)
    const spread = scanning ? Math.min(H * 0.84, count * 46) : R * 1.75
    const rayY = (i: number) => H / 2 + (count === 1 ? 0 : (i / count - 0.5) * spread)
    const step = count === 1 ? 26 : spread / count
    const rayRgb = (i: number) => {
      const k = count === 1 ? 0.3 : i / (count - 1)
      return k < 0.5 ? mix(mix(main, white, colors.light ? 0 : 0.35), main, k * 2) : mix(main, second, (k - 0.5) * 2)
    }
    if (!small) {
      for (let i = 0; i < count; i++) {
        const at = first + i
        const active = scanning && at === (segmentIndex ?? 0)
        const done = scanning && at < (segmentIndex ?? 0)
        const a = scanning ? (active ? 0.62 : done ? 0.4 : 0.1) : 0.46 + 0.14 * Math.sin(t * 0.9 + i * 0.8)
        const c = rayRgb(i)
        const g = ctx.createLinearGradient(exit.x, 0, right, 0)
        g.addColorStop(0, css(c, a))
        g.addColorStop(scanning ? 0.75 : 0.5, css(c, a * 0.5))
        g.addColorStop(1, css(c, scanning ? a * 0.28 : 0))
        ctx.fillStyle = g
        ctx.beginPath()
        ctx.moveTo(exit.x, exit.y)
        ctx.lineTo(right, rayY(i) + step * 0.08)
        ctx.lineTo(right, rayY(i) + step * 0.92)
        ctx.fill()
      }
      if (!scanning) {
        const g = ctx.createLinearGradient(Math.max(0, cx - R * 1.6), 0, enter.x, 0)
        const c = colors.light ? main : white
        g.addColorStop(0, css(c, 0))
        g.addColorStop(1, css(c, 0.6))
        ctx.fillStyle = g
        ctx.beginPath()
        ctx.moveTo(cx - R * 1.6, cy + R * 0.36)
        ctx.lineTo(enter.x, enter.y - R * 0.022)
        ctx.lineTo(enter.x, enter.y + R * 0.022)
        ctx.fill()
      }
    }

    // Dateien: links ungeordnet hinein, rechts geordnet auf dem Strahl des Ordners hinaus
    if (mode === 'scanning' && !reduced) {
      for (let k = 0; k < 2 && files.length < 95; k++) files.push({ x: -10 - Math.random() * 40, y: H * (0.06 + Math.random() * 0.88), v: 90 + Math.random() * 150, s: 1.2 + Math.random() * 1.9 })
      if (sparks.length < 26 && Math.random() < 0.4) sparks.push({ x: exit.x, ray: (segmentIndex ?? 0) - first, v: 150 + Math.random() * 130 })
    }
    ctx.fillStyle = `rgb(${colors.dot})`
    for (const f of files) {
      f.x += f.v * dt * pace * 0.6
      const k = Math.min(1, Math.max(0, f.x / enter.x))
      const y = f.y + (enter.y - f.y) * k * k * k
      ctx.globalAlpha = (0.25 + 0.65 * k) * Math.min(1, Math.max(0, f.x / 20))
      ctx.fillRect(f.x, y - f.s / 2, f.s * (1.5 + k * 4), f.s)
    }
    files = scanning ? files.filter((f) => f.x < enter.x) : []
    // Lichtpunkte enden vor dem Ordnernamen
    const names = Math.max(4, Math.floor((right - (cx + R * 1.05) - 12) / 6.7))
    const stop = (ray: number) => right - 20 - 6.7 * Math.min(names, layout[first + ray]?.label.length ?? 0) - 12
    for (const s of sparks) {
      s.x += s.v * dt * pace * 0.6
      const k = (s.x - exit.x) / (right - exit.x)
      ctx.globalAlpha = Math.min(1, Math.max(0, (stop(s.ray) - s.x) / 24))
      ctx.fillStyle = css(colors.light ? main : mix(rayRgb(Math.min(count - 1, Math.max(0, s.ray))), white, 0.6))
      ctx.fillRect(s.x, exit.y + (rayY(s.ray) + step / 2 - exit.y) * k - 1, 12, 2)
    }
    sparks = scanning ? sparks.filter((s) => s.x < stop(s.ray)) : []
    ctx.globalAlpha = 1

    // Drehung, Neigung, leichte Perspektive
    const turn = t * 0.42 + 0.2
    const [ct, st, cn, sn] = [Math.cos(turn), Math.sin(turn), Math.cos(TILT), Math.sin(TILT)]
    const rot = (v: V): V => {
      const x = v[0] * ct + v[2] * st
      const z = -v[0] * st + v[2] * ct
      return [x, v[1] * cn - z * sn, v[1] * sn + z * cn]
    }
    const seen = verts.map((v) => {
      const p = rot(v)
      const s = (R * 4.4) / (4.4 - p[2])
      return [cx + p[0] * s, cy - p[1] * s]
    })
    const trace = (f: number[]) => {
      ctx.beginPath()
      f.forEach((i, k) => (k ? ctx.lineTo(seen[i][0], seen[i][1]) : ctx.moveTo(seen[i][0], seen[i][1])))
      ctx.closePath()
    }
    const turned = normals.map(rot)
    // Ob eine Fläche nach vorn zeigt, entscheidet ihr Umlaufsinn im Bild, nicht nur die Normale
    const facing = turned.map((n, i) => {
      const m = faces[i].reduce((s, k) => { const p = rot(verts[k]); return [s[0] + p[0], s[1] + p[1], s[2] + p[2]] }, [0, 0, 0]).map((v) => v / faces[i].length) as V
      return dot(n, [-m[0], -m[1], 4.4 - m[2]]) > 0
    })
    const glints: [number, number, number][] = []
    for (const forward of [false, true]) {
      faces.forEach((f, i) => {
        if (facing[i] !== forward) return
        const n = turned[i]
        const key = Math.pow(Math.max(0, dot(n, KEY)), 1.4)
        const rim = Math.pow(Math.max(0, dot(n, RIM)), 1.6)
        const spec = Math.pow(Math.max(0, dot(n, HALF)), 26)
        // Funkeln: innere Spiegelungen wechseln beim Drehen
        const fire = Math.pow(0.5 + 0.5 * Math.sin(turn * 5 + i * 2.39), 7)
        const lit = scanning ? Math.min(1, Math.max(0, (shown * 1.12 - heights[i]) * 9 + 0.5)) : 1
        let c = mix(deep, main, 0.04 + key * 0.66 + fire * 0.3)
        c = mix(c, second, rim * 0.7)
        if (flash > 0) c = mix(c, flashRgb, flash * 0.45)
        const shine = Math.min(0.95, (spec * 0.9 + fire * (forward ? 0.5 : 0.25) + key * 0.1) * (0.15 + 0.85 * lit) + flash * 0.2)
        trace(f)
        if (small) ctx.fillStyle = css(mix(c, white, shine), 0.9)
        else {
          // Verlauf über die Fläche: Glanz an einer Ecke, Tiefe an der gegenüberliegenden Kante
          const [p, q, o] = [seen[f[i % f.length]], seen[f[(i + 1) % f.length]], seen[f[(i + 2) % f.length]]]
          const g = ctx.createLinearGradient(p[0], p[1], (q[0] + o[0]) / 2, (q[1] + o[1]) / 2)
          const strong = forward ? 0.16 + 0.76 * lit : 0.85
          g.addColorStop(0, css(mix(c, white, Math.min(1, shine + 0.12 * lit)), strong))
          g.addColorStop(0.5, css(mix(c, white, shine * 0.45), strong * 0.86))
          g.addColorStop(1, css(mix(c, deep, 0.5), strong * 0.7))
          ctx.fillStyle = g
        }
        ctx.fill()
        ctx.lineWidth = small ? 0.5 : forward ? 1.1 : 0.7
        ctx.strokeStyle = css(colors.light ? mix(main, white, forward ? 0.15 : 0.5) : mix(main, white, forward ? 0.6 : 0.2), forward ? 0.35 + 0.35 * lit : 0.25)
        ctx.stroke()
        if (forward && !small && spec > 0.45) glints.push([seen[f[0]][0], seen[f[0]][1], (spec - 0.45) * 1.8])
      })
    }

    // Funde glühen als Einschlüsse im Stein
    const found = mode === 'threat' || scanning ? Math.min(threats, inner.length) : 0
    for (let i = 0; i < found; i++) {
      const p = rot(inner[i])
      const [x, y] = [cx + p[0] * R, cy - p[1] * R]
      const size = R * (0.3 + 0.07 * Math.sin(t * 3 + i))
      const g = ctx.createRadialGradient(x, y, 0, x, y, size)
      g.addColorStop(0, 'rgba(255,240,235,1)')
      g.addColorStop(0.16, `rgba(${colors.threat},1)`)
      g.addColorStop(0.45, `rgba(${colors.threat},.38)`)
      g.addColorStop(1, `rgba(${colors.threat},0)`)
      ctx.fillStyle = g
      ctx.fillRect(x - size, y - size, size * 2, size * 2)
    }

    // Lichtsterne auf den Kanten, die gerade ins Licht drehen
    ctx.fillStyle = css(colors.light ? mix(main, white, 0.2) : white)
    for (const [x, y, k] of glints.slice(0, 3)) {
      const s = R * 0.2 * Math.min(1, k)
      ctx.globalAlpha = Math.min(1, k)
      ctx.beginPath()
      for (let q = 0; q < 8; q++) {
        const a = (q / 8) * TAU
        const l = q % 2 ? s * 0.09 : s
        ctx.lineTo(x + Math.cos(a) * l, y + Math.sin(a) * l)
      }
      ctx.fill()
    }
    ctx.globalAlpha = 1

    // Ordnernamen am Ende der Strahlen
    if (scanning && layout.length) {
      ctx.textAlign = 'right'
      ctx.textBaseline = 'middle'
      for (let i = 0; i < count; i++) {
        const at = first + i
        const active = at === (segmentIndex ?? 0)
        ctx.font = `${active ? 700 : 500} 11px "JetBrains Mono Variable", monospace`
        ctx.globalAlpha = active ? 1 : at < (segmentIndex ?? 0) ? 0.75 : 0.5
        ctx.fillStyle = active && !colors.light ? css(mix(main, white, 0.6)) : colors.text
        let text = layout[at].label
        if (text.length > names) text = `${text.slice(0, names - 1)}…`
        ctx.fillText(text, right - 10, rayY(i) + step / 2)
      }
      ctx.globalAlpha = 1
    }
  }

  function flash(c: string) {
    flashAt = performance.now()
    flashRgb = rgb(c)
    ctl?.kick()
  }
  $effect(() => {
    if (pulse !== lastPulse) {
      lastPulse = pulse
      flash(colors.safe)
    }
  })
  $effect(() => {
    if (threats > lastThreats && W > 0) flash(colors.threat)
    lastThreats = threats
  })
  $effect(() => {
    const m = mode
    if (lastMode && m !== lastMode) flash(m === 'threat' ? colors.threat : m === 'warn' || m === 'paused' ? colors.warn : colors.safe)
    lastMode = m
    ctl?.kick()
  })
  $effect(() => {
    void progress
    void segmentIndex
    ctl?.kick()
  })

  onMount(() => {
    colors = readColors()
    build()
    const ro = new ResizeObserver(() => {
      build()
      ctl?.kick()
    })
    ro.observe(host)
    const mo = new MutationObserver(() => {
      colors = readColors(colors)
      ctl?.kick()
    })
    mo.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme', 'data-palette'] })
    ctl = loop(host, draw)
    return () => {
      ctl?.stop()
      ro.disconnect()
      mo.disconnect()
    }
  })
</script>

<div class="scene" bind:this={host} aria-hidden="true"><canvas bind:this={canvas}></canvas></div>

<style>
  .scene {
    position: absolute;
    inset: 0;
    overflow: hidden;
    contain: strict;
  }
  canvas {
    display: block;
  }
</style>
