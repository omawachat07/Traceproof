import React, { useEffect, useRef, useState } from 'react';

interface FluidSimulationProps {
  className?: string;
  densityDissipation?: number;
  velocityDissipation?: number;
  splatRadius?: number;
  interactive?: boolean;
}

export const FluidSimulation: React.FC<FluidSimulationProps> = ({
  className = '',
  densityDissipation = 0.965,
  velocityDissipation = 0.98,
  splatRadius = 0.0035,
  interactive = true,
}) => {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [webglSupported, setWebglSupported] = useState<boolean>(true);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;

    // Check user preference for reduced motion
    const prefersReducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    if (prefersReducedMotion) {
      setWebglSupported(false);
      return;
    }

    // Initialize WebGL2
    const gl = canvas.getContext('webgl2', {
      alpha: true,
      depth: false,
      stencil: false,
      antialias: false,
      preserveDrawingBuffer: false,
      powerPreference: 'high-performance',
    });

    if (!gl) {
      setWebglSupported(false);
      return;
    }

    // Ensure floating-point / half-float color buffer support if available
    gl.getExtension('EXT_color_buffer_float');

    // Shader source helpers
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
        vec3 splat = exp(-d / uRadius) * uColor;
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
        // Subtle cyber glow enhancement with soft falloff
        float intensity = max(max(c.r, c.g), c.b);
        fragColor = vec4(c * 1.25, intensity * 0.7);
      }
    `;

    // Compile shader program helper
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
    const prgDivergence = createProgram(baseVertexShader, divergenceShader);
    const prgPressure = createProgram(baseVertexShader, pressureShader);
    const prgGradSub = createProgram(baseVertexShader, gradientSubtractShader);
    const prgDisplay = createProgram(baseVertexShader, displayShader);

    if (
      !prgClear ||
      !prgSplat ||
      !prgAdvection ||
      !prgDivergence ||
      !prgPressure ||
      !prgGradSub ||
      !prgDisplay
    ) {
      setWebglSupported(false);
      return;
    }

    // Screen quad buffer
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

    // Framebuffer Double-Buffer (Ping-Pong) Helper
    const simRes = 256; // High performance, crisp 256x256 fluid grid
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
    const pressureFBO = createDoubleFBO(simWidth, simHeight);

    // Interactive pointer state
    let lastX = 0;
    let lastY = 0;
    let hasMoved = false;

    // Fluid palette: Electric Cyan (#43D4F4) and Cyber Emerald (#71F0AB)
    const cyan = [0.26, 0.83, 0.96]; // #43D4F4 normalized
    const emerald = [0.44, 0.94, 0.67]; // #71F0AB normalized
    let colorToggle = 0;

    function splat(x: number, y: number, dx: number, dy: number, color: number[]) {
      gl!.viewport(0, 0, simWidth, simHeight);

      // Splat velocity
      gl!.useProgram(prgSplat!);
      gl!.uniform1i(gl!.getUniformLocation(prgSplat!, 'uTarget'), velocityFBO.read.attach(0));
      gl!.uniform1f(gl!.getUniformLocation(prgSplat!, 'uAspectRatio'), 1.0);
      gl!.uniform2f(gl!.getUniformLocation(prgSplat!, 'uPoint'), x, y);
      gl!.uniform3f(gl!.getUniformLocation(prgSplat!, 'uColor'), dx * 40.0, dy * 40.0, 0.0);
      gl!.uniform1f(gl!.getUniformLocation(prgSplat!, 'uRadius'), splatRadius);
      gl!.bindFramebuffer(gl!.FRAMEBUFFER, velocityFBO.write.fbo);
      gl!.drawArrays(gl!.TRIANGLES, 0, 6);
      velocityFBO.swap();

      // Splat density (dye)
      gl!.uniform1i(gl!.getUniformLocation(prgSplat!, 'uTarget'), densityFBO.read.attach(0));
      gl!.uniform3f(gl!.getUniformLocation(prgSplat!, 'uColor'), color[0], color[1], color[2]);
      gl!.bindFramebuffer(gl!.FRAMEBUFFER, densityFBO.write.fbo);
      gl!.drawArrays(gl!.TRIANGLES, 0, 6);
      densityFBO.swap();
    }

    // Pointer move listener on window so interaction feels seamless across the operations console
    const handlePointerMove = (e: MouseEvent | TouchEvent) => {
      if (!interactive) return;
      const rect = canvas.getBoundingClientRect();
      const clientX = 'touches' in e ? e.touches[0].clientX : (e as MouseEvent).clientX;
      const clientY = 'touches' in e ? e.touches[0].clientY : (e as MouseEvent).clientY;

      // Check if pointer is near or over the canvas viewport
      if (
        clientX < rect.left - 40 ||
        clientX > rect.right + 40 ||
        clientY < rect.top - 40 ||
        clientY > rect.bottom + 40
      ) {
        return;
      }

      const x = (clientX - rect.left) / rect.width;
      const y = 1.0 - (clientY - rect.top) / rect.height;

      if (!hasMoved) {
        lastX = x;
        lastY = y;
        hasMoved = true;
        return;
      }

      const dx = (x - lastX) * 1.5;
      const dy = (y - lastY) * 1.5;
      const speed = Math.sqrt(dx * dx + dy * dy);

      if (speed > 0.001) {
        colorToggle++;
        const chosenColor = colorToggle % 2 === 0 ? cyan : emerald;
        splat(x, y, dx, dy, chosenColor);
      }

      lastX = x;
      lastY = y;
    };

    // Ambient synthetic pulses so the cyber flow is subtly active even when idle
    let pulseTimer = 0;

    function updateAmbientFlow() {
      pulseTimer++;
      if (pulseTimer % 180 === 0) {
        // Periodic subtle sweep across the data flow pipeline
        const px = 0.2 + 0.6 * Math.sin(pulseTimer * 0.015);
        const py = 0.5 + 0.3 * Math.cos(pulseTimer * 0.02);
        const vx = 0.003 * Math.cos(pulseTimer * 0.02);
        const vy = 0.003 * Math.sin(pulseTimer * 0.02);
        splat(px, py, vx, vy, [cyan[0] * 0.4, cyan[1] * 0.4, cyan[2] * 0.4]);
      }
    }

    window.addEventListener('mousemove', handlePointerMove, { passive: true });
    window.addEventListener('touchmove', handlePointerMove, { passive: true });

    // Handle Resize
    function resizeCanvas() {
      if (!canvas) return;
      const dpr = Math.min(window.devicePixelRatio || 1, 1.5);
      const width = Math.floor(canvas.clientWidth * dpr);
      const height = Math.floor(canvas.clientHeight * dpr);
      if (canvas.width !== width || canvas.height !== height) {
        canvas.width = width;
        canvas.height = height;
      }
    }
    resizeCanvas();
    window.addEventListener('resize', resizeCanvas);

    // Initial subtle dye splash to activate the flow
    splat(0.4, 0.6, 0.004, 0.002, cyan);
    splat(0.6, 0.4, -0.004, -0.002, emerald);

    // Main animation loop
    let animId: number;

    const render = () => {
      animId = requestAnimationFrame(render);
      updateAmbientFlow();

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

      // 2. Advection (Density / Dye)
      gl!.uniform1i(gl!.getUniformLocation(prgAdvection, 'uVelocity'), velocityFBO.read.attach(0));
      gl!.uniform1i(gl!.getUniformLocation(prgAdvection, 'uSource'), densityFBO.read.attach(1));
      gl!.uniform1f(gl!.getUniformLocation(prgAdvection, 'uDissipation'), densityDissipation);
      gl!.bindFramebuffer(gl!.FRAMEBUFFER, densityFBO.write.fbo);
      gl!.drawArrays(gl!.TRIANGLES, 0, 6);
      densityFBO.swap();

      // 3. Divergence
      gl!.useProgram(prgDivergence);
      gl!.uniform1i(gl!.getUniformLocation(prgDivergence, 'uVelocity'), velocityFBO.read.attach(0));
      gl!.uniform2f(gl!.getUniformLocation(prgDivergence, 'uTexelSize'), texelSizeX, texelSizeY);
      gl!.bindFramebuffer(gl!.FRAMEBUFFER, divergenceFBO.fbo);
      gl!.drawArrays(gl!.TRIANGLES, 0, 6);

      // 4. Clear Pressure
      gl!.useProgram(prgClear);
      gl!.uniform1i(gl!.getUniformLocation(prgClear, 'uTexture'), pressureFBO.read.attach(0));
      gl!.uniform1f(gl!.getUniformLocation(prgClear, 'uValue'), 0.8);
      gl!.bindFramebuffer(gl!.FRAMEBUFFER, pressureFBO.write.fbo);
      gl!.drawArrays(gl!.TRIANGLES, 0, 6);
      pressureFBO.swap();

      // 5. Pressure Poisson Solve (Jacobi iterations)
      gl!.useProgram(prgPressure);
      gl!.uniform1i(gl!.getUniformLocation(prgPressure, 'uDivergence'), divergenceFBO.attach(1));
      gl!.uniform2f(gl!.getUniformLocation(prgPressure, 'uTexelSize'), texelSizeX, texelSizeY);

      for (let i = 0; i < 16; i++) {
        gl!.uniform1i(gl!.getUniformLocation(prgPressure, 'uPressure'), pressureFBO.read.attach(0));
        gl!.bindFramebuffer(gl!.FRAMEBUFFER, pressureFBO.write.fbo);
        gl!.drawArrays(gl!.TRIANGLES, 0, 6);
        pressureFBO.swap();
      }

      // 6. Subtract Pressure Gradient
      gl!.useProgram(prgGradSub);
      gl!.uniform1i(gl!.getUniformLocation(prgGradSub, 'uPressure'), pressureFBO.read.attach(0));
      gl!.uniform1i(gl!.getUniformLocation(prgGradSub, 'uVelocity'), velocityFBO.read.attach(1));
      gl!.uniform2f(gl!.getUniformLocation(prgGradSub, 'uTexelSize'), texelSizeX, texelSizeY);
      gl!.bindFramebuffer(gl!.FRAMEBUFFER, velocityFBO.write.fbo);
      gl!.drawArrays(gl!.TRIANGLES, 0, 6);
      velocityFBO.swap();

      // 7. Render Final Density to Screen Viewport
      gl!.viewport(0, 0, canvas!.width, canvas!.height);
      gl!.bindFramebuffer(gl!.FRAMEBUFFER, null);
      gl!.enable(gl!.BLEND);
      gl!.blendFunc(gl!.SRC_ALPHA, gl!.ONE_MINUS_SRC_ALPHA);
      gl!.useProgram(prgDisplay);
      gl!.uniform1i(gl!.getUniformLocation(prgDisplay, 'uDensity'), densityFBO.read.attach(0));
      gl!.drawArrays(gl!.TRIANGLES, 0, 6);
    };

    render();

    return () => {
      cancelAnimationFrame(animId);
      window.removeEventListener('mousemove', handlePointerMove);
      window.removeEventListener('touchmove', handlePointerMove);
      window.removeEventListener('resize', resizeCanvas);
      // Clean up WebGL resources
      gl.deleteBuffer(quadVbo);
      gl.deleteVertexArray(quadVao);
    };
  }, [densityDissipation, velocityDissipation, splatRadius, interactive]);

  if (!webglSupported) {
    // Elegant fallback: SVG static cyber data-flow grid when WebGL2 is not available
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
        display: 'block',
        touchAction: 'none',
      }}
    />
  );
};
