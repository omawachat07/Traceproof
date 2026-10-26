import React, { useEffect, useRef, useState, useCallback } from 'react';

/**
 * Global WebGL2 Stable-Fluids Engine with Vorticity Confinement
 * 
 * Implements Jos Stam's Stable Fluids algorithm with Eulerian advection,
 * divergence projection, Jacobi pressure Poisson solve, and vorticity
 * confinement for organic curling fluid dynamics across the TraceProof console.
 * 
 * Palette:
 * - Electric Cyan: #43D4F4
 * - Cyber Teal:    #43E7E0
 * - Cyber Emerald: #71F0AB
 */

export interface FluidSimulationProps {
  className?: string;
  enabled?: boolean;
  densityDissipation?: number;
  velocityDissipation?: number;
  curlStrength?: number;
  splatRadius?: number;
}

export const FluidSimulation: React.FC<FluidSimulationProps> = ({
  className = '',
  enabled = true,
  densityDissipation = 0.968,
  velocityDissipation = 0.975,
  curlStrength = 22.0,
  splatRadius = 0.0008,
}) => {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [webglSupported, setWebglSupported] = useState<boolean>(true);
  const animFrameRef = useRef<number | null>(null);

  const initSimulation = useCallback(() => {
    const canvas = canvasRef.current;
    if (!canvas) return () => {};

    // Check user preference for reduced motion (system preference or user settings)
    const userPrefReduced = typeof window !== 'undefined' && localStorage.getItem('traceproof_reduced_motion') === 'true';
    const prefersReducedMotion = userPrefReduced || window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    if (prefersReducedMotion || !enabled) {
      return () => {};
    }

    // Initialize WebGL2 Context
    const gl = canvas.getContext('webgl2', {
      alpha: true,
      depth: false,
      stencil: false,
      antialias: false,
      preserveDrawingBuffer: false,
      powerPreference: 'high-performance',
    });

    if (!gl) {
      console.warn('WebGL2 not supported on this device. Falling back to cyber grid.');
      setWebglSupported(false);
      return () => {};
    }

    // Support for half-float render targets
    const extColorBufferFloat = gl.getExtension('EXT_color_buffer_float');
    if (!extColorBufferFloat) {
      console.warn('EXT_color_buffer_float not supported.');
    }

    // --- SHADER SOURCES ---

    const baseVertexShader = `#version 300 es
      precision highp float;
      in vec2 aPosition;
      out vec2 vUv;
      void main() {
        vUv = 0.5 * (aPosition + 1.0);
        gl_Position = vec4(aPosition, 0.0, 1.0);
      }
    `;

    const clearShader = `#version 300 es
      precision highp float;
      in vec2 vUv;
      out vec4 fragColor;
      uniform sampler2D uTexture;
      uniform float uValue;
      void main() {
        fragColor = uValue * texture(uTexture, vUv);
      }
    `;

    const splatShader = `#version 300 es
      precision highp float;
      in vec2 vUv;
      out vec4 fragColor;
      uniform sampler2D uTarget;
      uniform float uAspectRatio;
      uniform vec3 uColor;
      uniform vec2 uPoint;
      uniform float uRadius;
      void main() {
        vec2 p = vUv - uPoint;
        p.x *= uAspectRatio;
        float d = dot(p, p);
        vec3 splat = exp(-d / max(uRadius, 0.00001)) * uColor;
        vec4 base = texture(uTarget, vUv);
        fragColor = vec4(base.rgb + splat, 1.0);
      }
    `;

    const advectionShader = `#version 300 es
      precision highp float;
      in vec2 vUv;
      out vec4 fragColor;
      uniform sampler2D uVelocity;
      uniform sampler2D uSource;
      uniform vec2 uTexelSize;
      uniform float uDt;
      uniform float uDissipation;
      void main() {
        vec2 coord = vUv - uDt * texture(uVelocity, vUv).xy * uTexelSize;
        fragColor = uDissipation * texture(uSource, coord);
      }
    `;

    // Vorticity calculation: curl = d(v_y)/dx - d(v_x)/dy
    const curlShader = `#version 300 es
      precision highp float;
      in vec2 vUv;
      out vec4 fragColor;
      uniform sampler2D uVelocity;
      uniform vec2 uTexelSize;
      void main() {
        float L = texture(uVelocity, vUv - vec2(uTexelSize.x, 0.0)).y;
        float R = texture(uVelocity, vUv + vec2(uTexelSize.x, 0.0)).y;
        float T = texture(uVelocity, vUv + vec2(0.0, uTexelSize.y)).x;
        float B = texture(uVelocity, vUv - vec2(0.0, uTexelSize.y)).x;
        float curl = 0.5 * ((R - L) - (T - B));
        fragColor = vec4(curl, 0.0, 0.0, 1.0);
      }
    `;

    // Vorticity Confinement: restores small-scale rotational vortices
    const vorticityShader = `#version 300 es
      precision highp float;
      in vec2 vUv;
      out vec4 fragColor;
      uniform sampler2D uVelocity;
      uniform sampler2D uCurl;
      uniform float uCurlStrength;
      uniform float uDt;
      uniform vec2 uTexelSize;
      void main() {
        float L = texture(uCurl, vUv - vec2(uTexelSize.x, 0.0)).x;
        float R = texture(uCurl, vUv + vec2(uTexelSize.x, 0.0)).x;
        float T = texture(uCurl, vUv + vec2(0.0, uTexelSize.y)).x;
        float B = texture(uCurl, vUv - vec2(0.0, uTexelSize.y)).x;
        float C = texture(uCurl, vUv).x;

        vec2 force = 0.5 * vec2(abs(T) - abs(B), -(abs(R) - abs(L)));
        float len = length(force) + 0.0001;
        force = (force / len) * uCurlStrength * C;

        vec2 vel = texture(uVelocity, vUv).xy;
        vel += force * uDt;
        fragColor = vec4(vel, 0.0, 1.0);
      }
    `;

    const divergenceShader = `#version 300 es
      precision highp float;
      in vec2 vUv;
      out vec4 fragColor;
      uniform sampler2D uVelocity;
      uniform vec2 uTexelSize;
      void main() {
        float L = texture(uVelocity, vUv - vec2(uTexelSize.x, 0.0)).x;
        float R = texture(uVelocity, vUv + vec2(uTexelSize.x, 0.0)).x;
        float T = texture(uVelocity, vUv + vec2(0.0, uTexelSize.y)).y;
        float B = texture(uVelocity, vUv - vec2(0.0, uTexelSize.y)).y;
        float div = 0.5 * (R - L + T - B);
        fragColor = vec4(div, 0.0, 0.0, 1.0);
      }
    `;

    const pressureShader = `#version 300 es
      precision highp float;
      in vec2 vUv;
      out vec4 fragColor;
      uniform sampler2D uPressure;
      uniform sampler2D uDivergence;
      uniform vec2 uTexelSize;
      void main() {
        float L = texture(uPressure, vUv - vec2(uTexelSize.x, 0.0)).x;
        float R = texture(uPressure, vUv + vec2(uTexelSize.x, 0.0)).x;
        float T = texture(uPressure, vUv + vec2(0.0, uTexelSize.y)).x;
        float B = texture(uPressure, vUv - vec2(0.0, uTexelSize.y)).x;
        float div = texture(uDivergence, vUv).x;
        float p = (L + R + T + B - div) * 0.25;
        fragColor = vec4(p, 0.0, 0.0, 1.0);
      }
    `;

    const gradientSubtractShader = `#version 300 es
      precision highp float;
      in vec2 vUv;
      out vec4 fragColor;
      uniform sampler2D uPressure;
      uniform sampler2D uVelocity;
      uniform vec2 uTexelSize;
      void main() {
        float L = texture(uPressure, vUv - vec2(uTexelSize.x, 0.0)).x;
        float R = texture(uPressure, vUv + vec2(uTexelSize.x, 0.0)).x;
        float T = texture(uPressure, vUv + vec2(0.0, uTexelSize.y)).x;
        float B = texture(uPressure, vUv - vec2(0.0, uTexelSize.y)).x;
        vec2 velocity = texture(uVelocity, vUv).xy;
        velocity.xy -= vec2(R - L, T - B) * 0.5;
        fragColor = vec4(velocity, 0.0, 1.0);
      }
    `;

    const displayShader = `#version 300 es
      precision highp float;
      in vec2 vUv;
      out vec4 fragColor;
      uniform sampler2D uDensity;
      void main() {
        vec3 c = texture(uDensity, vUv).rgb;
        float lum = max(max(c.r, c.g), c.b);
        // Dimensional liquid glow: restrained, refined highlights with soft falloff
        vec3 enhanced = c * 1.3;
        float alpha = clamp(lum * 0.75, 0.0, 0.85);
        fragColor = vec4(enhanced, alpha);
      }
    `;

    // Shader compilation helper
    function createProgram(vsSource: string, fsSource: string): WebGLProgram | null {
      const vs = gl!.createShader(gl!.VERTEX_SHADER);
      if (!vs) return null;
      gl!.shaderSource(vs, vsSource);
      gl!.compileShader(vs);
      if (!gl!.getShaderParameter(vs, gl!.COMPILE_STATUS)) {
        console.error('VS compile error:', gl!.getShaderInfoLog(vs));
        return null;
      }

      const fs = gl!.createShader(gl!.FRAGMENT_SHADER);
      if (!fs) return null;
      gl!.shaderSource(fs, fsSource);
      gl!.compileShader(fs);
      if (!gl!.getShaderParameter(fs, gl!.COMPILE_STATUS)) {
        console.error('FS compile error:', gl!.getShaderInfoLog(fs));
        return null;
      }

      const program = gl!.createProgram();
      if (!program) return null;
      gl!.attachShader(program, vs);
      gl!.attachShader(program, fs);
      gl!.linkProgram(program);
      if (!gl!.getProgramParameter(program, gl!.LINK_STATUS)) {
        console.error('Program link error:', gl!.getProgramInfoLog(program));
        return null;
      }
      return program;
    }

    const prgClear = createProgram(baseVertexShader, clearShader);
    const prgSplat = createProgram(baseVertexShader, splatShader);
    const prgAdvection = createProgram(baseVertexShader, advectionShader);
    const prgCurl = createProgram(baseVertexShader, curlShader);
    const prgVorticity = createProgram(baseVertexShader, vorticityShader);
    const prgDivergence = createProgram(baseVertexShader, divergenceShader);
    const prgPressure = createProgram(baseVertexShader, pressureShader);
    const prgGradSub = createProgram(baseVertexShader, gradientSubtractShader);
    const prgDisplay = createProgram(baseVertexShader, displayShader);

    if (
      !prgClear ||
      !prgSplat ||
      !prgAdvection ||
      !prgCurl ||
      !prgVorticity ||
      !prgDivergence ||
      !prgPressure ||
      !prgGradSub ||
      !prgDisplay
    ) {
      setWebglSupported(false);
      return () => {};
    }

    // Screen Quad VAO
    const quadVao = gl.createVertexArray();
    gl.bindVertexArray(quadVao);
    const quadVbo = gl.createBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, quadVbo);
    gl.bufferData(
      gl.ARRAY_BUFFER,
      new Float32Array([-1, -1, 1, -1, -1, 1, -1, 1, 1, -1, 1, 1]),
      gl.STATIC_DRAW
    );
    gl.enableVertexAttribArray(0);
    gl.vertexAttribPointer(0, 2, gl.FLOAT, false, 0, 0);

    // Framebuffer helper
    const simRes = 256;
    const simWidth = simRes;
    const simHeight = simRes;

    interface FBO {
      fbo: WebGLFramebuffer;
      texture: WebGLTexture;
      attach: (unit: number) => number;
    }

    function createFBO(w: number, h: number): FBO {
      const texture = gl!.createTexture()!;
      gl!.bindTexture(gl!.TEXTURE_2D, texture);
      gl!.texParameteri(gl!.TEXTURE_2D, gl!.TEXTURE_MIN_FILTER, gl!.LINEAR);
      gl!.texParameteri(gl!.TEXTURE_2D, gl!.TEXTURE_MAG_FILTER, gl!.LINEAR);
      gl!.texParameteri(gl!.TEXTURE_2D, gl!.TEXTURE_WRAP_S, gl!.CLAMP_TO_EDGE);
      gl!.texParameteri(gl!.TEXTURE_2D, gl!.TEXTURE_WRAP_T, gl!.CLAMP_TO_EDGE);
      gl!.texImage2D(
        gl!.TEXTURE_2D,
        0,
        gl!.RGBA16F,
        w,
        h,
        0,
        gl!.RGBA,
        gl!.HALF_FLOAT,
        null
      );

      const fbo = gl!.createFramebuffer()!;
      gl!.bindFramebuffer(gl!.FRAMEBUFFER, fbo);
      gl!.framebufferTexture2D(
        gl!.FRAMEBUFFER,
        gl!.COLOR_ATTACHMENT0,
        gl!.TEXTURE_2D,
        texture,
        0
      );

      return {
        fbo,
        texture,
        attach: (unit: number) => {
          gl!.activeTexture(gl!.TEXTURE0 + unit);
          gl!.bindTexture(gl!.TEXTURE_2D, texture);
          return unit;
        },
      };
    }

    interface DoubleFBO {
      read: FBO;
      write: FBO;
      swap: () => void;
    }

    function createDoubleFBO(w: number, h: number): DoubleFBO {
      let fbo1 = createFBO(w, h);
      let fbo2 = createFBO(w, h);
      return {
        get read() {
          return fbo1;
        },
        get write() {
          return fbo2;
        },
        swap: () => {
          const temp = fbo1;
          fbo1 = fbo2;
          fbo2 = temp;
        },
      };
    }

    const densityFBO = createDoubleFBO(simWidth, simHeight);
    const velocityFBO = createDoubleFBO(simWidth, simHeight);
    const divergenceFBO = createFBO(simWidth, simHeight);
    const curlFBO = createFBO(simWidth, simHeight);
    const pressureFBO = createDoubleFBO(simWidth, simHeight);

    // Dynamic Cyber Palette
    // Electric Cyan (#43D4F4), Cyber Teal (#43E7E0), Cyber Emerald (#71F0AB)
    const colorCyan = [0.263, 0.831, 0.957];
    const colorTeal = [0.263, 0.906, 0.878];
    const colorEmerald = [0.443, 0.941, 0.671];

    let colorPhase = 0;

    function getInterpolatedColor(): number[] {
      colorPhase = (colorPhase + 0.08) % 3.0;
      if (colorPhase < 1.0) {
        const t = colorPhase;
        return [
          colorCyan[0] * (1 - t) + colorTeal[0] * t,
          colorCyan[1] * (1 - t) + colorTeal[1] * t,
          colorCyan[2] * (1 - t) + colorTeal[2] * t,
        ];
      } else if (colorPhase < 2.0) {
        const t = colorPhase - 1.0;
        return [
          colorTeal[0] * (1 - t) + colorEmerald[0] * t,
          colorTeal[1] * (1 - t) + colorEmerald[1] * t,
          colorTeal[2] * (1 - t) + colorEmerald[2] * t,
        ];
      } else {
        const t = colorPhase - 2.0;
        return [
          colorEmerald[0] * (1 - t) + colorCyan[0] * t,
          colorEmerald[1] * (1 - t) + colorCyan[1] * t,
          colorEmerald[2] * (1 - t) + colorCyan[2] * t,
        ];
      }
    }

    function splat(
      x: number,
      y: number,
      dx: number,
      dy: number,
      color: number[],
      radius: number
    ) {
      gl!.viewport(0, 0, simWidth, simHeight);

      const aspect = window.innerWidth / Math.max(window.innerHeight, 1);

      // 1. Splat velocity (compact, precise injection)
      gl!.useProgram(prgSplat!);
      gl!.uniform1i(gl!.getUniformLocation(prgSplat!, 'uTarget'), velocityFBO.read.attach(0));
      gl!.uniform1f(gl!.getUniformLocation(prgSplat!, 'uAspectRatio'), aspect);
      gl!.uniform2f(gl!.getUniformLocation(prgSplat!, 'uPoint'), x, y);
      gl!.uniform3f(gl!.getUniformLocation(prgSplat!, 'uColor'), dx * 18.0, dy * 18.0, 0.0);
      gl!.uniform1f(gl!.getUniformLocation(prgSplat!, 'uRadius'), radius);
      gl!.bindFramebuffer(gl!.FRAMEBUFFER, velocityFBO.write.fbo);
      gl!.drawArrays(gl!.TRIANGLES, 0, 6);
      velocityFBO.swap();

      // 2. Splat dye density
      gl!.uniform1i(gl!.getUniformLocation(prgSplat!, 'uTarget'), densityFBO.read.attach(0));
      gl!.uniform3f(gl!.getUniformLocation(prgSplat!, 'uColor'), color[0], color[1], color[2]);
      gl!.bindFramebuffer(gl!.FRAMEBUFFER, densityFBO.write.fbo);
      gl!.drawArrays(gl!.TRIANGLES, 0, 6);
      densityFBO.swap();
    }

    // Pointer Interaction Handling (Global across all elements & overlays)
    let lastX = 0;
    let lastY = 0;
    let hasMoved = false;

    const handlePointerMove = (e: MouseEvent | TouchEvent) => {
      const clientX = 'touches' in e ? e.touches[0].clientX : (e as MouseEvent).clientX;
      const clientY = 'touches' in e ? e.touches[0].clientY : (e as MouseEvent).clientY;

      const x = clientX / window.innerWidth;
      const y = 1.0 - clientY / window.innerHeight;

      if (!hasMoved) {
        lastX = x;
        lastY = y;
        hasMoved = true;
        return;
      }

      const dx = x - lastX;
      const dy = y - lastY;
      const dist = Math.hypot(dx, dy);

      if (dist > 0.0003) {
        const speedMultiplier = Math.min(dist * 12.0, 1.8);
        const radius = splatRadius * (1.0 + speedMultiplier * 0.35);
        const currentColor = getInterpolatedColor();

        // Line-segment sub-splatting for fine, continuous liquid filament trails
        const steps = Math.min(Math.max(Math.ceil(dist / (splatRadius * 1.2)), 1), 8);
        for (let i = 1; i <= steps; i++) {
          const t = i / steps;
          const px = lastX + dx * t;
          const py = lastY + dy * t;
          splat(px, py, dx / steps, dy / steps, currentColor, radius);
        }
      }

      lastX = x;
      lastY = y;
    };

    // Global event listeners
    window.addEventListener('mousemove', handlePointerMove, { passive: true });
    window.addEventListener('touchmove', handlePointerMove, { passive: true });

    // Canvas Resizing with DPR Cap for optimal GPU frame-rates
    function resizeCanvas() {
      if (!canvas) return;
      const dpr = Math.min(window.devicePixelRatio || 1, 1.5);
      const width = Math.floor(window.innerWidth * dpr);
      const height = Math.floor(window.innerHeight * dpr);
      if (canvas.width !== width || canvas.height !== height) {
        canvas.width = width;
        canvas.height = height;
      }
    }
    resizeCanvas();
    window.addEventListener('resize', resizeCanvas);

    // Initial subtle wake-up ripples on startup
    splat(0.35, 0.55, 0.0015, 0.001, colorCyan, splatRadius * 1.2);
    splat(0.65, 0.45, -0.0015, -0.001, colorEmerald, splatRadius * 1.2);

    // Pause simulation loop when tab is hidden to save GPU cycles
    let isPaused = document.hidden;
    const handleVisibilityChange = () => {
      isPaused = document.hidden;
    };
    document.addEventListener('visibilitychange', handleVisibilityChange);

    // Context Loss & Restoration
    const handleContextLost = (e: Event) => {
      e.preventDefault();
      if (animFrameRef.current) {
        cancelAnimationFrame(animFrameRef.current);
      }
    };
    canvas.addEventListener('webglcontextlost', handleContextLost);

    // Main Stable-Fluids Simulation Loop
    const render = () => {
      animFrameRef.current = requestAnimationFrame(render);

      if (isPaused) return;

      const texelSizeX = 1.0 / simWidth;
      const texelSizeY = 1.0 / simHeight;
      const dt = 0.016;

      gl!.viewport(0, 0, simWidth, simHeight);
      gl!.bindVertexArray(quadVao);

      // 1. Advection (Velocity)
      gl!.useProgram(prgAdvection);
      gl!.uniform1i(gl!.getUniformLocation(prgAdvection, 'uVelocity'), velocityFBO.read.attach(0));
      gl!.uniform1i(gl!.getUniformLocation(prgAdvection, 'uSource'), velocityFBO.read.attach(1));
      gl!.uniform2f(gl!.getUniformLocation(prgAdvection, 'uTexelSize'), texelSizeX, texelSizeY);
      gl!.uniform1f(gl!.getUniformLocation(prgAdvection, 'uDt'), dt);
      gl!.uniform1f(gl!.getUniformLocation(prgAdvection, 'uDissipation'), velocityDissipation);
      gl!.bindFramebuffer(gl!.FRAMEBUFFER, velocityFBO.write.fbo);
      gl!.drawArrays(gl!.TRIANGLES, 0, 6);
      velocityFBO.swap();

      // 2. Vorticity Confinement: Step A (Compute Curl)
      gl!.useProgram(prgCurl);
      gl!.uniform1i(gl!.getUniformLocation(prgCurl, 'uVelocity'), velocityFBO.read.attach(0));
      gl!.uniform2f(gl!.getUniformLocation(prgCurl, 'uTexelSize'), texelSizeX, texelSizeY);
      gl!.bindFramebuffer(gl!.FRAMEBUFFER, curlFBO.fbo);
      gl!.drawArrays(gl!.TRIANGLES, 0, 6);

      // 2. Vorticity Confinement: Step B (Apply Rotational Force)
      gl!.useProgram(prgVorticity);
      gl!.uniform1i(gl!.getUniformLocation(prgVorticity, 'uVelocity'), velocityFBO.read.attach(0));
      gl!.uniform1i(gl!.getUniformLocation(prgVorticity, 'uCurl'), curlFBO.attach(1));
      gl!.uniform1f(gl!.getUniformLocation(prgVorticity, 'uCurlStrength'), curlStrength);
      gl!.uniform1f(gl!.getUniformLocation(prgVorticity, 'uDt'), dt);
      gl!.uniform2f(gl!.getUniformLocation(prgVorticity, 'uTexelSize'), texelSizeX, texelSizeY);
      gl!.bindFramebuffer(gl!.FRAMEBUFFER, velocityFBO.write.fbo);
      gl!.drawArrays(gl!.TRIANGLES, 0, 6);
      velocityFBO.swap();

      // 3. Advection (Dye Density)
      gl!.useProgram(prgAdvection);
      gl!.uniform1i(gl!.getUniformLocation(prgAdvection, 'uVelocity'), velocityFBO.read.attach(0));
      gl!.uniform1i(gl!.getUniformLocation(prgAdvection, 'uSource'), densityFBO.read.attach(1));
      gl!.uniform2f(gl!.getUniformLocation(prgAdvection, 'uTexelSize'), texelSizeX, texelSizeY);
      gl!.uniform1f(gl!.getUniformLocation(prgAdvection, 'uDt'), dt);
      gl!.uniform1f(gl!.getUniformLocation(prgAdvection, 'uDissipation'), densityDissipation);
      gl!.bindFramebuffer(gl!.FRAMEBUFFER, densityFBO.write.fbo);
      gl!.drawArrays(gl!.TRIANGLES, 0, 6);
      densityFBO.swap();

      // 4. Divergence Calculation
      gl!.useProgram(prgDivergence);
      gl!.uniform1i(gl!.getUniformLocation(prgDivergence, 'uVelocity'), velocityFBO.read.attach(0));
      gl!.uniform2f(gl!.getUniformLocation(prgDivergence, 'uTexelSize'), texelSizeX, texelSizeY);
      gl!.bindFramebuffer(gl!.FRAMEBUFFER, divergenceFBO.fbo);
      gl!.drawArrays(gl!.TRIANGLES, 0, 6);

      // 5. Clear Pressure (Decay prior pressure buffer)
      gl!.useProgram(prgClear);
      gl!.uniform1i(gl!.getUniformLocation(prgClear, 'uTexture'), pressureFBO.read.attach(0));
      gl!.uniform1f(gl!.getUniformLocation(prgClear, 'uValue'), 0.82);
      gl!.bindFramebuffer(gl!.FRAMEBUFFER, pressureFBO.write.fbo);
      gl!.drawArrays(gl!.TRIANGLES, 0, 6);
      pressureFBO.swap();

      // 6. Pressure Poisson Solve (Jacobi iterations)
      gl!.useProgram(prgPressure);
      gl!.uniform1i(gl!.getUniformLocation(prgPressure, 'uDivergence'), divergenceFBO.attach(1));
      gl!.uniform2f(gl!.getUniformLocation(prgPressure, 'uTexelSize'), texelSizeX, texelSizeY);

      for (let i = 0; i < 16; i++) {
        gl!.uniform1i(gl!.getUniformLocation(prgPressure, 'uPressure'), pressureFBO.read.attach(0));
        gl!.bindFramebuffer(gl!.FRAMEBUFFER, pressureFBO.write.fbo);
        gl!.drawArrays(gl!.TRIANGLES, 0, 6);
        pressureFBO.swap();
      }

      // 7. Subtract Pressure Gradient
      gl!.useProgram(prgGradSub);
      gl!.uniform1i(gl!.getUniformLocation(prgGradSub, 'uPressure'), pressureFBO.read.attach(0));
      gl!.uniform1i(gl!.getUniformLocation(prgGradSub, 'uVelocity'), velocityFBO.read.attach(1));
      gl!.uniform2f(gl!.getUniformLocation(prgGradSub, 'uTexelSize'), texelSizeX, texelSizeY);
      gl!.bindFramebuffer(gl!.FRAMEBUFFER, velocityFBO.write.fbo);
      gl!.drawArrays(gl!.TRIANGLES, 0, 6);
      velocityFBO.swap();

      // 8. Render Final Density to Viewport Canvas
      gl!.viewport(0, 0, canvas!.width, canvas!.height);
      gl!.bindFramebuffer(gl!.FRAMEBUFFER, null);
      gl!.enable(gl!.BLEND);
      gl!.blendFunc(gl!.SRC_ALPHA, gl!.ONE_MINUS_SRC_ALPHA);
      gl!.useProgram(prgDisplay);
      gl!.uniform1i(gl!.getUniformLocation(prgDisplay, 'uDensity'), densityFBO.read.attach(0));
      gl!.drawArrays(gl!.TRIANGLES, 0, 6);
    };

    render();

    // Comprehensive Resource Cleanup
    return () => {
      if (animFrameRef.current) {
        cancelAnimationFrame(animFrameRef.current);
      }
      window.removeEventListener('mousemove', handlePointerMove);
      window.removeEventListener('touchmove', handlePointerMove);
      window.removeEventListener('resize', resizeCanvas);
      document.removeEventListener('visibilitychange', handleVisibilityChange);
      canvas.removeEventListener('webglcontextlost', handleContextLost);

      // Clean up buffers
      gl.deleteBuffer(quadVbo);
      gl.deleteVertexArray(quadVao);

      // Clean up FBOs & textures
      const textures = [
        densityFBO.read.texture,
        densityFBO.write.texture,
        velocityFBO.read.texture,
        velocityFBO.write.texture,
        divergenceFBO.texture,
        curlFBO.texture,
        pressureFBO.read.texture,
        pressureFBO.write.texture,
      ];
      textures.forEach((t) => gl.deleteTexture(t));

      const fbos = [
        densityFBO.read.fbo,
        densityFBO.write.fbo,
        velocityFBO.read.fbo,
        velocityFBO.write.fbo,
        divergenceFBO.fbo,
        curlFBO.fbo,
        pressureFBO.read.fbo,
        pressureFBO.write.fbo,
      ];
      fbos.forEach((f) => gl.deleteFramebuffer(f));

      // Clean up programs
      [
        prgClear,
        prgSplat,
        prgAdvection,
        prgCurl,
        prgVorticity,
        prgDivergence,
        prgPressure,
        prgGradSub,
        prgDisplay,
      ].forEach((p) => gl.deleteProgram(p));
    };
  }, [enabled, densityDissipation, velocityDissipation, curlStrength, splatRadius]);

  useEffect(() => {
    let cleanup = initSimulation();
    const handleStorage = () => {
      cleanup();
      cleanup = initSimulation();
    };
    window.addEventListener('storage', handleStorage);
    return () => {
      cleanup();
      window.removeEventListener('storage', handleStorage);
    };
  }, [initSimulation]);

  if (!webglSupported) {
    // Subtle static cyber grid fallback for unsupported devices
    return (
      <div className={`pointer-events-none select-none opacity-20 ${className}`}>
        <svg className="w-full h-full" xmlns="http://www.w3.org/2000/svg">
          <defs>
            <pattern id="cyber-grid" width="32" height="32" patternUnits="userSpaceOnUse">
              <path d="M 32 0 L 0 0 0 32" fill="none" stroke="#243140" strokeWidth="0.5" />
              <circle cx="0" cy="0" r="1" fill="#43D4F4" opacity="0.6" />
            </pattern>
          </defs>
          <rect width="100%" height="100%" fill="url(#cyber-grid)" />
        </svg>
      </div>
    );
  }

  return (
    <canvas
      ref={canvasRef}
      className={`pointer-events-none select-none ${className}`}
      style={{
        display: enabled ? 'block' : 'none',
        touchAction: 'none',
      }}
    />
  );
};
