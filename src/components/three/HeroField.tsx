"use client";

import { Canvas, useFrame } from "@react-three/fiber";
import { useEffect, useMemo, useRef, useState, type RefObject } from "react";
import * as THREE from "three";
import { ScrollTrigger, useGSAP } from "@/components/motion/gsap";

/**
 * The hero's floor: a field of tiles that a scan beam sweeps across, the same
 * pass the code demo makes. Tiles lift as the beam crosses them; a few stay
 * lit red behind it, like flagged lines. Purely decorative (aria-hidden).
 */

const COLS = 64;
const ROWS = 34;
const SWEEP = 6.5; // seconds per pass
const NEAR_Z = 0;
const FAR_Z = NEAR_Z - ROWS;

const INK = new THREE.Color("#101214");
const BASE = new THREE.Color("#1c2229");
const BEAM = new THREE.Color("#7fb2ff");
const FLAG = new THREE.Color("#ff6b63");

type Inputs = { px: number; py: number; scroll: number };

/** Deterministic scatter so the flagged tiles are the same on every load. */
function isFlagged(i: number, x: number) {
  // Keep flags out from behind the headline and copy (left side).
  if (x < 3) return false;
  const h = Math.sin(i * 12.9898) * 43758.5453;
  return h - Math.floor(h) > 0.95;
}

function Field({ inputs, still }: { inputs: RefObject<Inputs>; still: boolean }) {
  const mesh = useRef<THREE.InstancedMesh>(null);
  const dummy = useMemo(() => new THREE.Object3D(), []);
  const tint = useMemo(() => new THREE.Color(), []);
  const tiles = useMemo(
    () =>
      Array.from({ length: COLS * ROWS }, (_, i) => {
        const x = (i % COLS) - COLS / 2 + 0.5;
        return { x, z: NEAR_Z - Math.floor(i / COLS), flagged: isFlagged(i, x) };
      }),
    [],
  );
  const look = useMemo(() => new THREE.Vector3(0, 0, -12), []);

  useFrame((state, delta) => {
    const m = mesh.current;
    if (!m) return;
    const t = still ? 0.62 : (state.clock.elapsedTime % SWEEP) / SWEEP;
    // The beam travels from the horizon towards the viewer.
    const beamZ = FAR_Z + (NEAR_Z - FAR_Z + 6) * t;
    const fadeOut = t > 0.9 ? 1 - (t - 0.9) / 0.1 : 1;

    tiles.forEach((tile, i) => {
      const d = tile.z - beamZ;
      const lift = Math.exp(-(d * d) / 1.6);
      const passed = d < 0;
      const h = 0.05 + lift * 0.55 + (tile.flagged && passed ? 0.16 * fadeOut : 0);
      dummy.position.set(tile.x, h / 2, tile.z);
      dummy.scale.set(0.78, h, 0.78);
      dummy.updateMatrix();
      m.setMatrixAt(i, dummy.matrix);

      tint.copy(BASE).lerp(BEAM, lift * 0.6);
      if (tile.flagged && passed) tint.lerp(FLAG, 0.6 * fadeOut);
      m.setColorAt(i, tint);
    });
    m.instanceMatrix.needsUpdate = true;
    if (m.instanceColor) m.instanceColor.needsUpdate = true;

    // Camera: a little parallax from the pointer, and it rises as the hero scrolls away.
    const { px, py, scroll } = inputs.current;
    const cam = state.camera;
    const k = still ? 1 : 1 - Math.exp(-3 * delta);
    cam.position.x += (px * 1.4 - cam.position.x) * k;
    cam.position.y += (6 + py * 0.5 + scroll * 3.5 - cam.position.y) * k;
    look.set(cam.position.x * 0.3, 0, -12 - scroll * 4);
    cam.lookAt(look);
  });

  return (
    <instancedMesh ref={mesh} args={[undefined, undefined, COLS * ROWS]} frustumCulled={false}>
      <boxGeometry args={[1, 1, 1]} />
      <meshLambertMaterial />
    </instancedMesh>
  );
}

export default function HeroField({ host }: { host: RefObject<HTMLElement | null> }) {
  const wrap = useRef<HTMLDivElement>(null);
  const inputs = useRef<Inputs>({ px: 0, py: 0, scroll: 0 });
  const [visible, setVisible] = useState(true);
  const [ready, setReady] = useState(false);
  const [still, setStill] = useState(false);

  useEffect(() => {
    const mq = window.matchMedia("(prefers-reduced-motion: reduce)");
    const sync = () => setStill(mq.matches);
    sync();
    mq.addEventListener("change", sync);
    return () => mq.removeEventListener("change", sync);
  }, []);

  // Stop rendering when the hero is off screen.
  useEffect(() => {
    const el = wrap.current;
    if (!el) return;
    const io = new IntersectionObserver(([entry]) => setVisible(entry.isIntersecting));
    io.observe(el);
    return () => io.disconnect();
  }, []);

  useEffect(() => {
    const el = host.current;
    if (!el || still) return;
    const onMove = (e: PointerEvent) => {
      const r = el.getBoundingClientRect();
      inputs.current.px = (e.clientX - r.left) / r.width - 0.5;
      inputs.current.py = (e.clientY - r.top) / r.height - 0.5;
    };
    el.addEventListener("pointermove", onMove);
    return () => el.removeEventListener("pointermove", onMove);
  }, [host, still]);

  useGSAP(
    () => {
      if (!host.current) return;
      ScrollTrigger.create({
        trigger: host.current,
        start: "top top",
        end: "bottom top",
        onUpdate: (self) => {
          inputs.current.scroll = self.progress;
        },
      });
    },
    { dependencies: [host] },
  );

  return (
    <div
      ref={wrap}
      aria-hidden="true"
      className={`pointer-events-none absolute inset-0 transition-opacity duration-[1.6s] ${ready ? "opacity-100" : "opacity-0"}`}
    >
      <Canvas
        dpr={[1, 1.75]}
        frameloop={still ? "demand" : visible ? "always" : "never"}
        camera={{ position: [0, 6, 9], fov: 46, near: 0.1, far: 60 }}
        gl={{ antialias: true, alpha: true, powerPreference: "low-power" }}
        onCreated={() => setReady(true)}
      >
        <fog attach="fog" args={[INK, 8, 34]} />
        <ambientLight intensity={1.4} />
        <directionalLight position={[4, 8, 6]} intensity={1.6} />
        <Field inputs={inputs} still={still} />
      </Canvas>
    </div>
  );
}
