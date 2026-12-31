namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using IMemoable = Org.BouncyCastle.Utilities.IMemoable;

/// <summary>Customizable SHAKE function.</summary>
public partial class CShakeDigest : ShakeDigest {
	private static readonly byte[] padding = new byte[100];

	private byte[] diff;

	/// <summary>Base constructor.</summary>
	/// <param name="bitLength">security strength (in bits) of the underlying SHAKE function, 128 or 256.</param>
	/// <param name="N">
	/// the function name string, note this is reserved for use by NIST. Avoid using it if not required.
	/// </param>
	/// <param name="S">the customization string - available for local use.</param>
	public CShakeDigest(int bitLength, byte[] N, byte[] S) : this(bitLength, CryptoServicePurpose.Any, N, S) {
	}

	/// <summary>Base constructor.</summary>
	/// <param name="bitLength">security strength (in bits) of the underlying SHAKE function, 128 or 256.</param>
	/// <param name="purpose">the purpose for constructing the CSHAKEDigest</param>
	/// <param name="N">
	/// the function name string, note this is reserved for use by NIST. Avoid using it if not required.
	/// </param>
	/// <param name="S">the customization string - available for local use.</param>
	public CShakeDigest(int bitLength, CryptoServicePurpose purpose, byte[] N, byte[] S) : base(bitLength, purpose) {
		if ((N == null || N.Length == 0) && (S == null || S.Length == 0)) {
			diff = null;
		}
		else {
			diff = Arrays.Concatenate(XofUtilities.LeftEncode(rate / 8), EncodeString(N), EncodeString(S));
			DiffPadAndAbsorb();
		}
	}

	public CShakeDigest(CShakeDigest source) : base(source) {
		this.diff = Arrays.Clone(source.diff);
	}

	public CShakeDigest(byte[] encodedState) : base(encodedState) {
		int sha3StateLength = state.Length * 8 + dataQueue.Length + 12 + 2;
		if (encodedState.Length != sha3StateLength) {
			this.diff = new byte[encodedState.Length - sha3StateLength];
			JavaSystem.Arraycopy(encodedState, sha3StateLength, diff, 0, diff.Length);
		}
		else {
			this.diff = null;
		}
	}

	private void CopyIn(CShakeDigest source) {
		base.CopyIn(source);
		this.diff = Arrays.Clone(source.diff);
	}

	// bytepad in SP 800-185
	private void DiffPadAndAbsorb() {
		int blockSize = rate / 8;
		Absorb(diff, 0, diff.Length);
		int delta = diff.Length % blockSize;
		// only add padding if needed
		if (delta != 0) {
			int required = blockSize - delta;
			while (required > padding.Length) {
				Absorb(padding, 0, padding.Length);
				required -= padding.Length;
			}
			Absorb(padding, 0, required);
		}
	}

	private byte[] EncodeString(byte[] str) {
		if (str == null || str.Length == 0) {
			return XofUtilities.LeftEncode(0);
		}
		return Arrays.Concatenate(XofUtilities.LeftEncode(str.Length * 8L), str);
	}

	public override string AlgorithmName {
		get {
			return "CSHAKE" + fixedOutputLength;
		}
	}

	public override int Output(byte[] @out, int outOff, int outLen) {
		if (diff != null) {
			if (!squeezing) {
				AbsorbBits(0x00, 2);
			}
			Squeeze(@out, outOff, ((long)outLen) * 8);
			return outLen;
		}
		else {
			return base.Output(@out, outOff, outLen);
		}
	}

	public override void Reset() {
		base.Reset();
		if (diff != null) {
			DiffPadAndAbsorb();
		}
	}

	public override byte[] EncodedState {
		get {
			int sha3StateLength = state.Length * 8 + dataQueue.Length + 12 + 2;
			byte[] encState;
			if (diff == null) {
				encState = new byte[sha3StateLength];
				base.GetEncodedState(encState);
			}
			else {
				encState = new byte[sha3StateLength + diff.Length];
				base.GetEncodedState(encState);
				JavaSystem.Arraycopy(diff, 0, encState, sha3StateLength, diff.Length);
			}
			return encState;
		}
	}

	public override IMemoable Copy() {
		return new CShakeDigest(this);
	}

	public override void Reset(IMemoable other) {
		CShakeDigest d = (CShakeDigest)other;
		CopyIn(d);
	}
}
