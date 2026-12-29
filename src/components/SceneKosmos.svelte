<script lang="ts">
  // Look „Kosmos“: ein Schwarzes Loch mit glühender Scheibe. Das Licht hinter dem Loch wird wie in
  // der Natur um den Schatten gebogen. Beim Prüfen stürzen die Dateien spiralförmig hinein, der
  // Lichtring zeigt den Fortschritt, die äußere Bahn die Ordner.
  import { onMount } from 'svelte'
  import { bands, fitCanvas, loop, readColors, seeded, type Band, type Colors, type SceneProps } from './scene'

  let { mode, progress = 0, segments = [], segmentIndex = 0, threats = 0, pulse = 0, labels = [] }: SceneProps = $props()

  const TAU = Math.PI * 2
  const INNER = 1.72
  const OUTER = 4.3
  const ORBIT = 4.55
  const TILT = 0.19 // Blick knapp über die Scheibe
  const ROLL = -0.17
  const cosR = Math.cos(ROLL)
  const sinR = Math.sin(ROLL)
  const LEVELS = 6

  interface Streak { a: number; phase: number; speed: number; len: number; lift: number; weight: number }
  interface Faller { a: number; phase: number; v: number }

  let host: HTMLDivElement
  let canvas: HTMLCanvasElement
  let W = 0
  let H = 0
  let dpr = 1
  let r = 40
  let colors: Colors = readColors()
  let streaks: Streak[] = []
  let fallers: Faller[] = []
  let waves: { born: number; rgb: string }[] = []
  // Ruhende Teile (Schein, Scheibenkörper, Schatten) werden nur bei neuer Größe oder Farbe gezeichnet
  let back: HTMLCanvasElement | null = null
  let front: HTMLCanvasElement | null = null
  let painted = ''
  let clock = 0
  let lastNow = 0
  let pace = 1
  let shown = 0
  let lastPulse = 0
  let lastThreats = 0
  let lastMode: string | null = null
  let ctl: { kick: () => void; stop: () => void } | null = null

  const layout = $derived<Band[]>(bands(segments, labels))
  const accent = () => (mode === 'threat' ? colors.threat : mode === 'warn' || mode === 'paused' ? colors.warn : mode === 'setup' ? colors.dot : colors.safe)
  const calm = () => mode === 'safe' || mode === 'scanning' || mode === 'counting'
  // Heißer Innenrand: im Dunkeln fast weiß, auf hellem Grund die kräftige Akzentfarbe
  const hot = () => (colors.light ? accent() : mix(accent(), '255,255,255', 0.72))
  const outer = () => (calm() ? colors.haze : accent())

  function mix(a: string, b: string, k: number) {
    const x = a.split(',').map(Number)
    const y = b.split(',').map(Number)
    return x.map((v, i) => Math.round(v + (y[i] - v) * k)).join(',')
  }

  // Punkt der Scheibe auf dem Bild. side = 1: Hauptbild, -1: das schwächere zweite Bild unter dem Loch
  const out = { x: 0, y: 0 }
  function project(a: number, ang: number, lift: number, side: 1 | -1) {
    let x = a * Math.cos(ang)
    const z = a * Math.sin(ang)
    let y = z * TILT - lift
    if (side < 0) {
      // Zweites Bild: schmiegt sich von unten an den Schatten
      const b = 1.12 + 0.13 * (a - INNER)
      x = b * Math.cos(ang)
      y = -b * Math.sin(ang)
    } else if (z < 0) {
      // Licht von hinten wird vom Loch weggebogen, je tiefer, desto stärker: ein runder Bogen
      const b = Math.hypot(x, y)
      const k = (1 + Math.sqrt(1 + (3.4 * -z) / (b * b))) / 2
      x *= k
      y *= k
    }
    out.x = W / 2 + (x * cosR - y * sinR) * r
    out.y = H / 2 + (x * sinR + y * cosR) * r
    return out
  }

  // Die Seite, die sich auf uns zu dreht, leuchtet heller
  const beam = (ang: number) => Math.pow(1 - 0.42 * Math.cos(ang), 2)

  function build() {
    ;({ W, H, dpr } = fitCanvas(host, canvas))
    r = Math.min(W / 9.3, H / 5.6)
    const rnd = seeded(77)
    const n = Math.round(Math.min(430, Math.max(70, r * 8)))
    streaks = Array.from({ length: n }, () => {
      const a = INNER + (OUTER - INNER) * Math.pow(rnd(), 1.5)
      return { a, phase: rnd() * TAU, speed: 2.1 * Math.pow(a, -1.5), len: 0.16 + rnd() * 0.5, lift: (rnd() - 0.5) * 0.05 * a, weight: 0.35 + rnd() * 0.65 }
    })
    painted = ''
  }

  function sheet() {
    const c = document.createElement('canvas')
    c.width = canvas.width
    c.height = canvas.height
    const g = c.getContext('2d')!
    g.setTransform(dpr, 0, 0, dpr, 0, 0)
    g.lineCap = 'butt'
    return [c, g] as const
  }

  function paint() {
    const key = [accent(), hot(), outer(), W, H, colors.light].join('|')
    if (key === painted) return
    painted = key
    const [b, gb] = sheet()
    const [f, gf] = sheet()
    const cx = W / 2
    const cy = H / 2
    const glow = gb.createRadialGradient(cx, cy, r * 0.8, cx, cy, Math.min(W, H) / 2)
    glow.addColorStop(0, `rgba(${accent()},${colors.light ? 0.2 : 0.34})`)
    glow.addColorStop(0.4, `rgba(${outer()},.12)`)
    glow.addColorStop(1, `rgba(${outer()},0)`)
    gb.fillStyle = glow
    gb.fillRect(0, 0, W, H)

    const body = (g: CanvasRenderingContext2D, from: number, to: number, side: 1 | -1, strength: number) => {
      const rings = 22
      for (let i = 0; i < rings; i++) {
        const k = i / (rings - 1)
        const a = INNER + (OUTER - INNER) * k
        const rgb = k < 0.13 ? hot() : k < 0.5 ? mix(accent(), outer(), k) : outer()
        const parts = 44
        g.lineWidth = Math.max(0.8, r * (side > 0 ? 0.1 : 0.05))
        for (let j = 0; j < parts; j++) {
          const a0 = from + ((to - from) * j) / parts
          const a1 = from + ((to - from) * (j + 1)) / parts
          g.strokeStyle = `rgba(${rgb},${Math.min(1, strength * Math.pow(1 - k, 1.15) * beam((a0 + a1) / 2) * (side < 0 ? Math.abs(Math.sin((a0 + a1) / 2)) : 1) * (0.75 + 0.25 * Math.sin(i * 2.7)))})`
          g.beginPath()
          for (let q = 0; q <= 3; q++) {
            const p = project(a, a0 + ((a1 - a0) * q) / 3, 0, side)
            if (q) g.lineTo(p.x, p.y)
            else g.moveTo(p.x, p.y)
          }
          g.stroke()
        }
      }
    }
    const s = colors.light ? 0.5 : 0.42
    body(gb, Math.PI, TAU, -1, s * 0.7)
    body(gb, Math.PI, TAU, 1, s)
    body(gf, 0, Math.PI, 1, s)

    // Schatten und Lichtring
    gb.fillStyle = colors.light ? `rgb(${mix(accent(), '6,10,24', 0.84)})` : `rgb(${mix(accent(), '0,0,0', 0.975)})`
    gb.beginPath()
    gb.arc(cx, cy, r * 1.05, 0, TAU)
    gb.fill()
    for (const [w, a] of [[0.34, 0.1], [0.17, 0.2], [0.05, 0.95]]) {
      gb.strokeStyle = `rgba(${w < 0.1 ? hot() : accent()},${a})`
      gb.lineWidth = Math.max(0.7, r * w)
      gb.beginPath()
      gb.arc(cx, cy, r * 1.07, 0, TAU)
      gb.stroke()
    }
    back = b
    front = f
  }

  // Striche nach Helligkeit und Farbe gesammelt: wenige Zeichenaufrufe statt tausender
  function streakLayer(ctx: CanvasRenderingContext2D, t: number, behind: boolean, side: 1 | -1, strength: number) {
    const paths: (Path2D | undefined)[] = []
    const steps = r < 14 ? 3 : 6
    for (const s of streaks) {
      const head = s.phase + t * s.speed
      const heat = s.a < 2.15 ? 0 : s.a < 3 ? 1 : 2
      let bin = -1
      for (let i = 0; i < steps; i++) {
        const a0 = head - s.len * (1 - i / steps)
        const a1 = head - s.len * (1 - (i + 1) / steps)
        if (Math.sin((a0 + a1) / 2) < 0 !== behind) {
          bin = -1
          continue
        }
        const light = s.weight * ((i + 1) / steps) * Math.pow(INNER / s.a, 1.1) * beam(a1)
        const level = Math.min(LEVELS - 1, Math.floor(light * LEVELS * 0.72))
        const next = heat * LEVELS + level
        const path = (paths[next] ??= new Path2D())
        if (next !== bin) {
          const p = project(s.a, a0, s.lift, side)
          path.moveTo(p.x, p.y)
          bin = next
        }
        const p = project(s.a, a1, s.lift, side)
        path.lineTo(p.x, p.y)
      }
    }
    const rgb = [hot(), accent(), outer()]
    ctx.lineWidth = Math.max(0.6, r * (side > 0 ? 0.03 : 0.018))
    paths.forEach((p, i) => {
      if (!p) return
      ctx.globalAlpha = Math.min(1, ((i % LEVELS) + 0.7) / LEVELS) * strength
      ctx.strokeStyle = `rgb(${rgb[Math.floor(i / LEVELS)]})`
      ctx.stroke(p)
    })
  }

  function orbitArc(ctx: CanvasRenderingContext2D, a: number, from: number, to: number) {
    const n = Math.max(2, Math.ceil((to - from) / 0.07))
    ctx.beginPath()
    for (let i = 0; i <= n; i++) {
      const p = project(a, from + ((to - from) * i) / n, 0, 1)
      if (i) ctx.lineTo(p.x, p.y)
      else ctx.moveTo(p.x, p.y)
    }
    ctx.stroke()
  }

  function draw(now: number, reduced: boolean) {
    const ctx = canvas.getContext('2d')
    if (!ctx || !streaks.length) return
    const dt = lastNow ? Math.min(0.05, (now - lastNow) / 1000) : 0
    lastNow = now
    const scanning = mode === 'scanning' || mode === 'paused'
    pace += ((mode === 'paused' ? 0.1 : scanning || mode === 'counting' ? 1.9 : 1) - pace) * 0.04
    clock += dt * pace
    const t = reduced ? 3 : clock
    paint()

    ctx.setTransform(1, 0, 0, 1, 0, 0)
    ctx.globalAlpha = 1
    ctx.clearRect(0, 0, canvas.width, canvas.height)
    if (back) ctx.drawImage(back, 0, 0)
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
    ctx.lineCap = 'round'
    ctx.lineJoin = 'round'
    // Hinter dem Loch: Das Licht liegt außerhalb des Schattens, die Reihenfolge ist deshalb frei
    streakLayer(ctx, t, true, -1, 0.55)
    streakLayer(ctx, t, true, 1, 1)

    if (scanning) {
      // Äußere Bahn: ein Abschnitt je Ordner
      for (let i = 0; i < layout.length; i++) {
        const b = layout[i]
        const active = i === segmentIndex
        const done = i < (segmentIndex ?? 0)
        ctx.globalAlpha = active ? 1 : done ? 0.6 : 0.26
        ctx.strokeStyle = `rgb(${active || done ? accent() : colors.dot})`
        ctx.lineWidth = active ? 2.6 : 1.3
        orbitArc(ctx, ORBIT, b.start * TAU + 0.02, Math.max(b.start * TAU + 0.03, b.end * TAU - 0.02))
      }
    }

    if (front) {
      ctx.setTransform(1, 0, 0, 1, 0, 0)
      ctx.globalAlpha = 1
      ctx.drawImage(front, 0, 0)
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
    }
    streakLayer(ctx, t, false, 1, 1)

    // Dateien stürzen auf Spiralbahnen hinein
    if (mode === 'scanning' && !reduced) {
      for (let k = 0; k < 2 && fallers.length < 110; k++) fallers.push({ a: 4.35 + Math.random() * 1.1, phase: Math.random() * TAU, v: 0.5 + Math.random() * 0.6 })
    }
    if (fallers.length) {
      const bins = [new Path2D(), new Path2D(), new Path2D()]
      for (const q of fallers) {
        const a0 = q.a
        const p0 = q.phase
        q.a -= dt * pace * q.v * (0.5 + 3.4 / q.a)
        q.phase += dt * pace * 3.4 * Math.pow(q.a, -1.2)
        const tail = Math.min(0.42, 1.05 / q.a)
        const path = bins[q.a > 4.4 ? 0 : q.a > 3 ? 1 : 2]
        for (let i = 0; i <= 7; i++) {
          const p = project(q.a + (a0 - q.a + 0.12) * (i / 7), p0 + (q.phase - p0) - (tail * i) / 7, 0, 1)
          if (i) path.lineTo(p.x, p.y)
          else path.moveTo(p.x, p.y)
        }
      }
      fallers = fallers.filter((q) => q.a > 1.15)
      ctx.strokeStyle = `rgb(${hot()})`
      ctx.lineWidth = Math.max(0.9, r * 0.024)
      bins.forEach((b, i) => {
        ctx.globalAlpha = [0.4, 0.7, 1][i]
        ctx.stroke(b)
      })
    }

    if (scanning) {
      // Fortschritt als Lichtring um den Schatten
      shown += (progress - shown) * (reduced ? 1 : 0.08)
      ctx.strokeStyle = `rgb(${hot()})`
      for (const [w, a] of [[0.26, 0.22], [0.09, 1]]) {
        ctx.globalAlpha = a
        ctx.lineWidth = r * w
        ctx.beginPath()
        ctx.arc(W / 2, H / 2, r * 1.07, -Math.PI / 2, -Math.PI / 2 + Math.max(0.02, shown) * TAU)
        ctx.stroke()
      }
      // Name des Ordners, der gerade geprüft wird
      const b = layout[segmentIndex ?? 0]
      if (b) {
        ctx.font = '600 11.5px "JetBrains Mono Variable", monospace'
        ctx.textBaseline = 'alphabetic'
        ctx.textAlign = 'left'
        const text = b.label.length > 34 ? `…${b.label.slice(-33)}` : b.label
        ctx.globalAlpha = 1
        ctx.fillStyle = `rgb(${accent()})`
        ctx.fillText(text, 10, H - 12)
      }
    } else shown = 0

    // Funde: rote Körper auf eigenen Bahnen
    const n = mode === 'threat' || scanning ? Math.min(threats, 5) : 0
    for (let i = 0; i < n; i++) {
      const a = 2.3 + i * 0.45
      const head = t * 2.4 * Math.pow(a, -1.5) + i * 2.1
      ctx.strokeStyle = ctx.fillStyle = `rgb(${colors.threat})`
      ctx.globalAlpha = 0.75
      ctx.lineWidth = Math.max(1, r * 0.06)
      orbitArc(ctx, a, head - 0.5, head)
      const p = project(a, head, 0, 1)
      for (const [s, al] of [[0.3, 0.22], [0.12, 1]]) {
        ctx.globalAlpha = al
        ctx.beginPath()
        ctx.arc(p.x, p.y, Math.max(1.5, r * s), 0, TAU)
        ctx.fill()
      }
    }

    // Druckwelle in der Scheibenebene: Ereignis, Fund oder Ende einer Prüfung
    waves = waves.filter((w) => now - w.born < 1700)
    for (const w of waves) {
      const k = Math.max(0, (now - w.born) / 1700)
      ctx.globalAlpha = (1 - k) * 0.85
      ctx.strokeStyle = `rgb(${w.rgb})`
      ctx.lineWidth = Math.max(1, r * 0.07 * (1 - k))
      orbitArc(ctx, 1.3 + (1 - Math.pow(1 - k, 2.4)) * 3.3, 0, TAU)
    }
    ctx.globalAlpha = 1
  }

  $effect(() => {
    if (pulse !== lastPulse) {
      lastPulse = pulse
      waves.push({ born: performance.now(), rgb: colors.safe })
      ctl?.kick()
    }
  })
  $effect(() => {
    if (threats > lastThreats && W > 0) waves.push({ born: performance.now(), rgb: colors.threat })
    lastThreats = threats
    ctl?.kick()
  })
  $effect(() => {
    const m = mode
    if (lastMode && m !== lastMode) waves.push({ born: performance.now(), rgb: accent() })
    if (m !== 'scanning' && m !== 'paused') fallers = []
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
