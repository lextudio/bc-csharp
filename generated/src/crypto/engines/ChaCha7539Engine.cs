namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/// <summary>Implementation of Daniel J. Bernstein's ChaCha stream cipher.</summary>
public partial class ChaCha7539Engine : Salsa20Engine {
	/// <summary>Creates a 20 rounds ChaCha engine.</summary>
	public ChaCha7539Engine() {
	}

	public override string AlgorithmName {
		get {
			return "ChaCha7539";
		}
	}

	protected override int NonceSize {
		get {
			return 12;
		}
	}

	protected override void AdvanceCounter(long diff) {
		int hi = (int)(diff >>> 32);
		int lo = (int)diff;
		if (hi > 0) {
			throw new System.InvalidOperationException("attempt to increase counter past 2^32.");
		}
		int oldState = engineState[12];
		engineState[12] += lo;
		// unsigned overflow: the 32-bit counter wrapped past 2^32 iff its unsigned value decreased
		if ((engineState[12] & 0xffffffffL) < (oldState & 0xffffffffL)) {
			throw new System.InvalidOperationException("attempt to increase counter past 2^32.");
		}
	}

	protected override void AdvanceCounter() {
		if (++engineState[12] == 0) {
			throw new System.InvalidOperationException("attempt to increase counter past 2^32.");
		}
	}

	protected override void RetreatCounter(long diff) {
		int hi = (int)(diff >>> 32);
		int lo = (int)diff;
		if (hi != 0) {
			throw new System.InvalidOperationException("attempt to reduce counter past zero.");
		}
		if ((engineState[12] & 0xffffffffL) >= (lo & 0xffffffffL)) {
			engineState[12] -= lo;
		}
		else {
			throw new System.InvalidOperationException("attempt to reduce counter past zero.");
		}
	}

	protected override void RetreatCounter() {
		if (engineState[12] == 0) {
			throw new System.InvalidOperationException("attempt to reduce counter past zero.");
		}
		--engineState[12];
	}

	protected override long Counter {
		get {
			return engineState[12] & 0xffffffffL;
		}
	}

	protected override void ResetCounter() {
		engineState[12] = 0;
	}

	protected override void SetKey(byte[] keyBytes, byte[] ivBytes) {
		if (keyBytes != null) {
			if (keyBytes.Length != 32) {
				throw new System.ArgumentException(AlgorithmName + " requires 256 bit key");
			}
			PackTauOrSigma(keyBytes.Length, engineState, 0);
			// Key
			Pack.LittleEndianToInt(keyBytes, 0, engineState, 4, 8);
		}
		// IV
		Pack.LittleEndianToInt(ivBytes, 0, engineState, 13, 3);
	}

	protected override void GenerateKeyStream(byte[] output) {
		ChaChaEngine.ChachaCore(rounds, engineState, x);
		Pack.IntToLittleEndian(x, output, 0);
	}
}
