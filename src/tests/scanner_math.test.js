import assert from 'node:assert/strict';
import test from 'node:test';
import {
  DEFAULT_INSET_CORNERS,
  FULL_FRAME_CORNERS,
  computeHomography,
  orderCorners,
} from '../../../src/utils/documentScanner.js';

test('Document Scanner Homography & Corner Ordering Suite', async (t) => {
  await t.test('1. orderCorners normalizes arbitrary 4-corner order into [TL, TR, BR, BL]', () => {
    const shuffled = [
      { x: 0.85, y: 0.9 }, // BR
      { x: 0.15, y: 0.1 }, // TL
      { x: 0.12, y: 0.88 }, // BL
      { x: 0.82, y: 0.14 }, // TR
    ];
    const [tl, tr, br, bl] = orderCorners(shuffled);
    assert.deepEqual(tl, { x: 0.15, y: 0.1 });
    assert.deepEqual(tr, { x: 0.82, y: 0.14 });
    assert.deepEqual(br, { x: 0.85, y: 0.9 });
    assert.deepEqual(bl, { x: 0.12, y: 0.88 });
  });

  await t.test('2. computeHomography maps destination rectangle corners accurately back to tilted paper corners', () => {
    // Tilted A4 paper inside a 1000x1400 camera frame
    const srcPts = [
      { x: 200, y: 180 }, // TL
      { x: 820, y: 220 }, // TR
      { x: 880, y: 1200 }, // BR
      { x: 150, y: 1160 }, // BL
    ];
    const dstPts = [
      { x: 0, y: 0 },
      { x: 699, y: 0 },
      { x: 699, y: 999 },
      { x: 0, y: 999 },
    ];
    const H = computeHomography(srcPts, dstPts);
    assert.equal(H.length, 9);

    for (let i = 0; i < 4; i++) {
      const { x, y } = dstPts[i];
      const denom = H[6] * x + H[7] * y + H[8];
      const sx = (H[0] * x + H[1] * y + H[2]) / denom;
      const sy = (H[3] * x + H[4] * y + H[5]) / denom;
      assert.ok(Math.abs(sx - srcPts[i].x) < 1e-4);
      assert.ok(Math.abs(sy - srcPts[i].y) < 1e-4);
    }
  });

  await t.test('3. Default inset and full-frame fallback corners are valid normalized quads', () => {
    assert.equal(FULL_FRAME_CORNERS.length, 4);
    assert.equal(DEFAULT_INSET_CORNERS.length, 4);
    assert.deepEqual(FULL_FRAME_CORNERS[0], { x: 0, y: 0 });
    assert.deepEqual(FULL_FRAME_CORNERS[2], { x: 1, y: 1 });
  });
});
