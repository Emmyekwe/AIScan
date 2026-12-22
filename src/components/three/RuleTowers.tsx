"use client";

import { Canvas, useFrame } from "@react-three/fiber";
import { useEffect, useMemo, useRef, useState, type RefObject } from "react";
import * as THREE from "three";
import type { Severity } from "@/lib/scanner/types";

/**
 * The coverage ledger as a model: one column per OWASP risk, one block per
 * rule, coloured by severity (the same colours as the ledger's bars). The
 * column for the row being read lifts and the rest step back. Decorative: the
 * ledger beside it carries the same data as text.
 */

export type TowerColumn = { code: string; severities: Severity[] };

const SEV_HEX: Record<Severity, string> = {
  critical: "#a3161b",
  high: "#b8400b",
  medium: "#a87200",
  low: "#1f4fa8",
  info: "#6b7278",
};
const DIM = new THREE.Color("#d6d7d2");

const SPACING = 1.18;
const BLOCK_H = 0.34;
const BLOCK_GAP = 0.07;

function Fit({ width }: { width: number }) {
  const fitted = useRef("");
  useFrame((state) => {
    // Re-fit only when the canvas size changes; mutating the camera through state is the fiber way.
    const key = `${state.size.width}x${state.size.height}`;
    if (fitted.current === key) return;
    fitted.current = key;
    const cam = state.camera as THREE.OrthographicCamera;
    cam.zoom = state.size.width / (width * 1.02);
    cam.lookAt(0, 1.1, 0);
    cam.updateProjectionMatrix();
  });
  return null;
}

function Column({
  col,
  index,
  x,
  active,
  dimBy,
  still,
}: {
  col: TowerColumn;
  index: number;
  x: number;
  active: number | null;
  dimBy: number;
  still: boolean;
}) {
  const group = useRef<THREE.Group>(null);
  const mats = useRef<Array<THREE.MeshStandardMaterial | null>>([]);
  const colors = useMemo(() => col.severities.map((s) => new THREE.Color(SEV_HEX[s])), [col.severities]);
  const tmp = useMemo(() => new THREE.Color(), []);
  const edges = useMemo(() => new THREE.EdgesGeometry(new THREE.BoxGeometry(0.86, 0.04, 0.86)), []);
  useEffect(() => () => edges.dispose(), [edges]);

  useFrame((_, delta) => {
    const g = group.current;
    if (!g) return;
    const isActive = active === index;
    const dimmed = active !== null && !isActive;
    const k = still ? 1 : 1 - Math.exp(-8 * delta);
    g.position.y += ((isActive ? 0.45 : 0) - g.position.y) * k;
    mats.current.forEach((m, i) => {
      if (!m) return;
      tmp.copy(colors[i]).lerp(DIM, dimmed ? dimBy : 0);
      m.color.lerp(tmp, k);
    });
  });

  return (
    <group ref={group} position={[x, 0, 0]}>
      {col.severities.length === 0 ? (
        // Risks with no fixed rule: an empty outline, "needs human review".
        <lineSegments geometry={edges} position={[0, 0.02, 0]}>
          <lineBasicMaterial color="#8d9096" />
        </lineSegments>
      ) : (
        col.severities.map((s, i) => (
          <mesh key={i} position={[0, BLOCK_H / 2 + i * (BLOCK_H + BLOCK_GAP), 0]} castShadow>
            <boxGeometry args={[0.86, BLOCK_H, 0.86]} />
            <meshStandardMaterial
              ref={(m) => {
                mats.current[i] = m;
              }}
              color={SEV_HEX[s]}
              roughness={0.55}
              metalness={0.05}
            />
          </mesh>
        ))
      )}
    </group>
  );
}

function Towers({
  columns,
  active,
  rotation,
  still,
}: {
  columns: TowerColumn[];
  active: number | null;
  rotation: RefObject<number>;
  still: boolean;
}) {
  const group = useRef<THREE.Group>(null);
  const offset = ((columns.length - 1) * SPACING) / 2;
  // An empty risk (no fixed rule) has nothing to lift, so the others only step back a little.
  const dimBy = active !== null && columns[active]?.severities.length === 0 ? 0.4 : 0.78;

  useFrame((_, delta) => {
    const g = group.current;
    if (!g) return;
    const target = still ? -0.12 : -0.42 + rotation.current * 0.6;
    g.rotation.y += (target - g.rotation.y) * (still ? 1 : 1 - Math.exp(-4 * delta));
  });

  return (
    <group ref={group}>
      {columns.map((c, i) => (
        <Column key={c.code} col={c} index={i} x={i * SPACING - offset} active={active} dimBy={dimBy} still={still} />
      ))}
      <mesh rotation-x={-Math.PI / 2} receiveShadow>
        <planeGeometry args={[40, 40]} />
        <shadowMaterial opacity={0.14} />
      </mesh>
    </group>
  );
}

export default function RuleTowers({
  columns,
  active,
  rotation,
}: {
  columns: TowerColumn[];
  active: number | null;
  /** 0..1, how far the coverage section has scrolled; turns the model. */
  rotation: RefObject<number>;
}) {
  const wrap = useRef<HTMLDivElement>(null);
  const [visible, setVisible] = useState(false);
  const [still, setStill] = useState(false);

  useEffect(() => {
    const mq = window.matchMedia("(prefers-reduced-motion: reduce)");
    const sync = () => setStill(mq.matches);
    sync();
    mq.addEventListener("change", sync);
    return () => mq.removeEventListener("change", sync);
  }, []);

  useEffect(() => {
    const el = wrap.current;
    if (!el) return;
    const io = new IntersectionObserver(([entry]) => setVisible(entry.isIntersecting), { rootMargin: "100px" });
    io.observe(el);
    return () => io.disconnect();
  }, []);

  return (
    <div ref={wrap} aria-hidden="true" className="absolute inset-0">
      <Canvas
        orthographic
        shadows="percentage"
        dpr={[1, 2]}
        frameloop={still ? "demand" : visible ? "always" : "never"}
        camera={{ position: [7, 7.5, 12], near: 0.1, far: 100, zoom: 40 }}
        gl={{ antialias: true, alpha: true, powerPreference: "low-power" }}
      >
        <Fit width={columns.length * SPACING} />
        <hemisphereLight args={["#ffffff", "#c9cac4", 2.2]} />
        <directionalLight
          position={[-5, 9, 6]}
          intensity={2.4}
          castShadow
          shadow-mapSize={[1024, 1024]}
          shadow-camera-left={-9}
          shadow-camera-right={9}
          shadow-camera-top={9}
          shadow-camera-bottom={-9}
        />
        <Towers columns={columns} active={active} rotation={rotation} still={still} />
      </Canvas>
    </div>
  );
}
