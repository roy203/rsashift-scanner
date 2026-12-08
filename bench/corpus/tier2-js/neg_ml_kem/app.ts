import { ml_kem768 } from '@noble/post-quantum/ml-kem';

export function keys() {
  return ml_kem768.keygen();
}
