import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import test from "node:test";
import * as three from "three";
import { PerspectiveCamera, Scene, Vector2 } from "three";
import { EffectComposer } from "three/examples/jsm/postprocessing/EffectComposer.js";
import { OutputPass } from "three/examples/jsm/postprocessing/OutputPass.js";
import { UnrealBloomPass } from "three/examples/jsm/postprocessing/UnrealBloomPass.js";
import ts from "typescript";

const require = createRequire(import.meta.url);

test("unmounting bloom releases every owned render target and material across repeated mounts", () => {
  // Use real Three passes and their dispose events. Only React's mount/unmount
  // boundary and the renderer are replaced; this needs no WebGL context.
  for (let cycle = 0; cycle < 2; cycle += 1) {
    const effects: (() => void | (() => void))[] = [];
    let composer: EffectComposer | undefined;
    class ObservedComposer extends EffectComposer {
      constructor(...args: ConstructorParameters<typeof EffectComposer>) {
        super(...args);
        composer = this;
      }
    }
    const mocks: Record<string, unknown> = {
      three,
      react: {
        useMemo: (factory: () => unknown) => factory(),
        useEffect: (effect: () => void | (() => void)) => effects.push(effect),
      },
      "@react-three/fiber": {
        useFrame: () => {},
        useThree: () => ({
          gl: { getPixelRatio: () => 1, getSize: (size: Vector2) => size.set(640, 480) },
          scene: new Scene(), camera: new PerspectiveCamera(), size: { width: 640, height: 480 },
        }),
      },
      "three/examples/jsm/postprocessing/EffectComposer.js": { EffectComposer: ObservedComposer },
    };
    const compiled = ts.transpileModule(
      readFileSync(new URL("../components/nexus/effects.tsx", import.meta.url), "utf8"),
      { compilerOptions: { module: ts.ModuleKind.CommonJS, jsx: ts.JsxEmit.ReactJSX } },
    ).outputText;
    const module = { exports: {} as Record<string, unknown> };
    new Function("require", "module", "exports", compiled)(
      (id: string) => Object.hasOwn(mocks, id) ? mocks[id] : require(id), module, module.exports,
    );
    (module.exports.Bloom as (props: { strength: number }) => null)({ strength: 0.85 });
    assert.ok(composer);
    const bloom = composer.passes.find((pass) => pass instanceof UnrealBloomPass);
    const output = composer.passes.find((pass) => pass instanceof OutputPass);
    assert.ok(bloom instanceof UnrealBloomPass);
    assert.ok(output instanceof OutputPass);
    const resources = [
      composer.renderTarget1, composer.renderTarget2, composer.copyPass.material,
      bloom.renderTargetBright, ...bloom.renderTargetsHorizontal, ...bloom.renderTargetsVertical,
      bloom.materialHighPassFilter, ...bloom.separableBlurMaterials, bloom.compositeMaterial,
      bloom.blendMaterial, output.material,
    ];
    const disposed = new Map(resources.map((resource) => [resource, 0]));
    for (const resource of resources) {
      resource.addEventListener("dispose", () => disposed.set(resource, disposed.get(resource)! + 1));
    }
    const cleanup = effects.map((effect) => effect());
    for (const teardown of cleanup) teardown?.();
    assert.equal(resources.length, 23);
    assert.deepEqual([...disposed.values()], resources.map(() => 1));
  }
});
