import { bigIntBitLength } from './bigintMath';
import {
  estimateInfeasibleBsgs,
  MAX_SOLVABLE_ORDER_BITS,
  solveBsgs,
  type BsgsProgress,
  type BsgsResult,
} from './bsgs';

export interface BsgsWorkerRequest {
  readonly epoch: number;
  readonly p: string;
  readonly g: string;
  readonly targetA: string;
  /** Optional second target B (used under active Mallory MitM so Eve can crack both legs honestly). */
  readonly targetB?: string;
  readonly order: string;
  readonly exponentMaxBits: number;
}

export type SerializedBsgsResult =
  | {
      readonly status: 'cracked';
      readonly exponent: string;
      readonly serverExponent?: string;
      readonly stepsDone: number;
      readonly elapsedMs: number;
      readonly opsPerSec: number;
      readonly tableSize: number;
    }
  | Exclude<BsgsResult, { readonly status: 'cracked' }>;

export type BsgsWorkerResponse =
  | {
      readonly type: 'progress';
      readonly epoch: number;
      readonly progress: BsgsProgress;
    }
  | {
      readonly type: 'done';
      readonly epoch: number;
      readonly result: SerializedBsgsResult;
    }
  | {
      readonly type: 'error';
      readonly epoch: number;
      readonly message: string;
    };

self.onmessage = (event: MessageEvent<BsgsWorkerRequest>) => {
  const req = event.data;
  try {
    const p = BigInt(req.p);
    const g = BigInt(req.g);
    const targetA = BigInt(req.targetA);
    const targetB = req.targetB ? BigInt(req.targetB) : null;
    const order = BigInt(req.order);
    const orderBits = bigIntBitLength(order);

    if (orderBits > MAX_SOLVABLE_ORDER_BITS) {
      const infeasible = estimateInfeasibleBsgs(p, g, order, req.exponentMaxBits);
      const msg: BsgsWorkerResponse = {
        type: 'done',
        epoch: req.epoch,
        result: infeasible,
      };
      self.postMessage(msg);
      return;
    }

    const chunkSize = orderBits <= 16 ? 64 : 2500;
    const solvedA = solveBsgs({
      p,
      g,
      targetY: targetA,
      order,
      chunkSize,
      onProgress: (progress) => {
        const msg: BsgsWorkerResponse = {
          type: 'progress',
          epoch: req.epoch,
          progress,
        };
        self.postMessage(msg);
      },
    });

    if (solvedA.status !== 'cracked') {
      const msg: BsgsWorkerResponse = {
        type: 'done',
        epoch: req.epoch,
        result: solvedA,
      };
      self.postMessage(msg);
      return;
    }

    let serverExponent: string | undefined;
    let totalSteps = solvedA.stepsDone;
    let totalElapsed = solvedA.elapsedMs;

    if (targetB !== null) {
      const solvedB = solveBsgs({
        p,
        g,
        targetY: targetB,
        order,
        chunkSize,
      });
      if (solvedB.status === 'cracked') {
        serverExponent = solvedB.exponent.toString(10);
      }
      totalSteps += solvedB.stepsDone;
      totalElapsed += solvedB.elapsedMs;
    }

    const serialized: SerializedBsgsResult = {
      status: 'cracked',
      exponent: solvedA.exponent.toString(10),
      serverExponent,
      stepsDone: totalSteps,
      elapsedMs: totalElapsed,
      opsPerSec: Math.round((totalSteps / Math.max(0.1, totalElapsed)) * 1000),
      tableSize: solvedA.tableSize,
    };

    const msg: BsgsWorkerResponse = {
      type: 'done',
      epoch: req.epoch,
      result: serialized,
    };
    self.postMessage(msg);
  } catch (err) {
    const msg: BsgsWorkerResponse = {
      type: 'error',
      epoch: req.epoch,
      message: err instanceof Error ? err.message : 'BSGS worker encountered an error.',
    };
    self.postMessage(msg);
  }
};
