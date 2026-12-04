// Reactive Three.js 3D Backdrop synced to MoreInLaw-Kernel state
import * as THREE from 'https://esm.sh/three@0.170.0';

export function createKernelScene(canvas) {
  const renderer = new THREE.WebGLRenderer({ canvas, antialias: true, alpha: true });
  renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
  renderer.setSize(window.innerWidth, window.innerHeight);

  const scene = new THREE.Scene();
  const camera = new THREE.PerspectiveCamera(48, window.innerWidth / window.innerHeight, 0.1, 100);
  camera.position.set(0, 1.4, 9.2);
  camera.lookAt(0, 0, 0);

  // Subtle ambient + directional glow
  scene.add(new THREE.AmbientLight(0x94a3b8, 0.6));
  const keyLight = new THREE.PointLight(0x38bdf8, 2.4, 30);
  keyLight.position.set(5, 5, 6);
  scene.add(keyLight);

  const root = new THREE.Group();
  scene.add(root);

  // Central Kernel Core (icosahedron wireframe + inner crystal)
  const coreGeo = new THREE.IcosahedronGeometry(1.55, 1);
  const coreMat = new THREE.MeshBasicMaterial({
    color: 0x38bdf8,
    wireframe: true,
    transparent: true,
    opacity: 0.24,
  });
  const coreMesh = new THREE.Mesh(coreGeo, coreMat);
  root.add(coreMesh);

  const innerGeo = new THREE.OctahedronGeometry(0.75, 0);
  const innerMat = new THREE.MeshBasicMaterial({
    color: 0x22d3ee,
    wireframe: true,
    transparent: true,
    opacity: 0.35,
  });
  const innerMesh = new THREE.Mesh(innerGeo, innerMat);
  root.add(innerMesh);

  // Shield Dome (brightens in "protects" mode or when blocking attacks)
  const shieldGeo = new THREE.SphereGeometry(2.25, 24, 16);
  const shieldMat = new THREE.MeshBasicMaterial({
    color: 0x10b981,
    wireframe: true,
    transparent: true,
    opacity: 0.06,
  });
  const shieldMesh = new THREE.Mesh(shieldGeo, shieldMat);
  root.add(shieldMesh);

  // 10 Frozen Default Relays in orbital ring
  const relayGroup = new THREE.Group();
  root.add(relayGroup);
  const relayNodes = [];
  const relayLines = [];
  const orbitRadius = 3.85;

  for (let i = 0; i < 10; i++) {
    const angle = (i / 10) * Math.PI * 2;
    const x = Math.cos(angle) * orbitRadius;
    const z = Math.sin(angle) * orbitRadius;
    const y = Math.sin(angle * 2) * 0.45;

    const dot = new THREE.Mesh(
      new THREE.SphereGeometry(0.11, 10, 10),
      new THREE.MeshBasicMaterial({ color: 0x38bdf8, transparent: true, opacity: 0.85 })
    );
    dot.position.set(x, y, z);
    relayGroup.add(dot);
    relayNodes.push(dot);

    const lineGeo = new THREE.BufferGeometry().setFromPoints([
      new THREE.Vector3(0, 0, 0),
      new THREE.Vector3(x, y, z),
    ]);
    const lineMat = new THREE.LineBasicMaterial({
      color: 0x38bdf8,
      transparent: true,
      opacity: 0.16,
    });
    const line = new THREE.Line(lineGeo, lineMat);
    relayGroup.add(line);
    relayLines.push(line);
  }

  // Ambient star/packet field
  const starCount = 160;
  const starPos = new Float32Array(starCount * 3);
  for (let i = 0; i < starCount; i++) {
    const r = 4.5 + Math.random() * 9;
    const theta = Math.random() * Math.PI * 2;
    const phi = Math.acos(2 * Math.random() - 1);
    starPos[i * 3] = r * Math.sin(phi) * Math.cos(theta);
    starPos[i * 3 + 1] = r * Math.cos(phi) * 0.6;
    starPos[i * 3 + 2] = r * Math.sin(phi) * Math.sin(theta);
  }
  const starGeo = new THREE.BufferGeometry();
  starGeo.setAttribute('position', new THREE.BufferAttribute(starPos, 3));
  const stars = new THREE.Points(
    starGeo,
    new THREE.PointsMaterial({ color: 0x64748b, size: 0.05, transparent: true, opacity: 0.55 })
  );
  scene.add(stars);

  // Expanding shockwave rings triggered on actions/faults
  const pulses = [];
  function triggerPulse(hexColor = '#38bdf8', intensity = 1) {
    const ringGeo = new THREE.RingGeometry(0.9, 1.02, 48);
    const ringMat = new THREE.MeshBasicMaterial({
      color: new THREE.Color(hexColor),
      side: THREE.DoubleSide,
      transparent: true,
      opacity: 0.65 * intensity,
    });
    const ring = new THREE.Mesh(ringGeo, ringMat);
    ring.rotation.x = Math.PI / 2 + (Math.random() - 0.5) * 0.4;
    ring.rotation.y = (Math.random() - 0.5) * 0.4;
    root.add(ring);
    pulses.push({ mesh: ring, age: 0 });
  }

  // Synced state updated from React
  const state = {
    mode: 'does',
    disabledRelays: new Set(),
    faultCount: 0,
    forked: false,
  };

  function updateState(next) {
    Object.assign(state, next);
  }

  const targetColor = new THREE.Color(0x38bdf8);
  let rafId = 0;
  let t = 0;

  function animate() {
    rafId = requestAnimationFrame(animate);
    t += 0.008;

    // Mode-reactive palette
    if (state.forked) targetColor.set(0xfb923c);
    else if (state.mode === 'protects') targetColor.set(0x10b981);
    else if (state.mode === 'connects') targetColor.set(0x818cf8);
    else if (state.mode === 'whatif' && state.faultCount > 0) targetColor.set(0xff4d6d);
    else targetColor.set(0x38bdf8);

    coreMat.color.lerp(targetColor, 0.05);
    innerMat.color.lerp(targetColor, 0.05);

    const speed = state.faultCount > 0 ? 1.8 : 1.0;
    coreMesh.rotation.y += 0.004 * speed;
    coreMesh.rotation.x += 0.002 * speed;
    innerMesh.rotation.y -= 0.009 * speed;
    innerMesh.rotation.z += 0.005 * speed;

    // Shield visibility
    const targetShield = state.mode === 'protects' ? 0.22 : state.faultCount > 0 ? 0.14 : 0.05;
    shieldMat.opacity += (targetShield - shieldMat.opacity) * 0.06;
    shieldMesh.rotation.y -= 0.002;

    // Relay ring rotation & online/offline visual state
    relayGroup.rotation.y += state.mode === 'connects' ? 0.0045 : 0.0018;
    for (let i = 0; i < 10; i++) {
      const off = state.disabledRelays.has(i);
      const dot = relayNodes[i];
      const line = relayLines[i];
      dot.material.color.setHex(off ? 0x334155 : state.mode === 'connects' ? 0x38bdf8 : 0x64748b);
      dot.material.opacity = off ? 0.25 : 0.9;
      dot.scale.setScalar(off ? 0.6 : 1 + Math.sin(t * 3 + i) * 0.15);
      line.material.opacity = off ? 0.02 : state.mode === 'connects' ? 0.3 : 0.1;
      line.material.color.setHex(off ? 0x1e293b : 0x38bdf8);
    }

    stars.rotation.y += 0.0006;

    // Animate pulses
    for (let i = pulses.length - 1; i >= 0; i--) {
      const p = pulses[i];
      p.age += 0.022;
      const s = 1 + p.age * 4.5;
      p.mesh.scale.setScalar(s);
      p.mesh.material.opacity = Math.max(0, 0.65 * (1 - p.age));
      if (p.age >= 1) {
        root.remove(p.mesh);
        p.mesh.geometry.dispose();
        p.mesh.material.dispose();
        pulses.splice(i, 1);
      }
    }

    renderer.render(scene, camera);
  }
  animate();

  function onResize() {
    camera.aspect = window.innerWidth / window.innerHeight;
    camera.updateProjectionMatrix();
    renderer.setSize(window.innerWidth, window.innerHeight);
  }
  window.addEventListener('resize', onResize);

  return {
    updateState,
    triggerPulse,
    dispose() {
      cancelAnimationFrame(rafId);
      window.removeEventListener('resize', onResize);
      renderer.dispose();
    },
  };
}
