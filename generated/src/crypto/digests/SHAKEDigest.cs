namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using ICryptoServiceProperties = Org.BouncyCastle.Crypto.ICryptoServiceProperties;
using IMemoable = Org.BouncyCastle.Utilities.IMemoable;
using ISavableDigest = Org.BouncyCastle.Crypto.ISavableDigest;
using IXof = Org.BouncyCastle.Crypto.IXof;

/// <summary>
/// implementation of SHAKE based on following KeccakNISTInterface.c from https://keccak.noekeon.org/
/// </summary>
/// <remarks>
/// Following the naming conventions used in the C source code to enable easy review of the implementation.
/// </remarks>
public partial class ShakeDigest : KeccakDigest, IXof, ISavableDigest {
	private static int CheckBitLength(int bitStrength) {
		switch (bitStrength) {
		case 128:
		case 256:
			return bitStrength;
		default:
			throw new System.ArgumentException("'bitStrength' " + bitStrength + " not supported for SHAKE");
		}
	}

	public ShakeDigest() : this(128) {
	}

	public ShakeDigest(CryptoServicePurpose purpose) : this(128, purpose) {
	}

	/// <summary>Base constructor.</summary>
	/// <param name="bitStrength">the security strength in bits of the XOF.</param>
	public ShakeDigest(int bitStrength) : base(CheckBitLength(bitStrength), CryptoServicePurpose.Any) {
	}

	/// <summary>Base constructor.</summary>
	/// <param name="bitStrength">the security strength in bits of the XOF.</param>
	/// <param name="purpose">the purpose of the digest will be used for.</param>
	public ShakeDigest(int bitStrength, CryptoServicePurpose purpose) : base(CheckBitLength(bitStrength), purpose) {
	}

	/// <summary>Clone constructor</summary>
	/// <param name="source">the other digest to be copied.</param>
	public ShakeDigest(ShakeDigest source) : base(source) {
	}

	public ShakeDigest(byte[] encodedState) : base(encodedState) {
	}

	public override string AlgorithmName {
		get {
			return "SHAKE" + fixedOutputLength;
		}
	}

	public override int GetDigestSize() {
		return fixedOutputLength / 4;
	}

	public override int DoFinal(byte[] @out, int outOff) {
		return OutputFinal(@out, outOff, GetDigestSize());
	}

	public virtual int OutputFinal(byte[] @out, int outOff, int outLen) {
		int length = Output(@out, outOff, outLen);
		Reset();
		return length;
	}

	public virtual int Output(byte[] @out, int outOff, int outLen) {
		if (!squeezing) {
			AbsorbBits(0x0F, 4);
		}
		Squeeze(@out, outOff, ((long)outLen) * 8);
		return outLen;
	}

	/*
	 * TODO Possible API change to support partial-byte suffixes.
	 */
	protected override int DoFinal(byte[] @out, int outOff, byte partialByte, int partialBits) {
		return DoFinal(@out, outOff, GetDigestSize(), partialByte, partialBits);
	}

	/*
	 * TODO Possible API change to support partial-byte suffixes.
	 */
	protected virtual int DoFinal(byte[] @out, int outOff, int outLen, byte partialByte, int partialBits) {
		if (partialBits < 0 || partialBits > 7) {
			throw new System.ArgumentException("'partialBits' must be in the range [0,7]");
		}
		int finalInput = ((sbyte)partialByte & ((1 << partialBits) - 1)) | (0x0F << partialBits);
		int finalBits = partialBits + 4;
		if (finalBits >= 8) {
			Absorb((byte)finalInput);
			finalBits -= 8;
			finalInput >>>= 8;
		}
		if (finalBits > 0) {
			AbsorbBits(finalInput, finalBits);
		}
		Squeeze(@out, outOff, ((long)outLen) * 8);
		Reset();
		return outLen;
	}

	protected override ICryptoServiceProperties CryptoServiceProperties() {
		return Utils.GetDefaultProperties(this, purpose);
	}

	public virtual byte[] EncodedState {
		get {
			byte[] encState = new byte[state.Length * 8 + dataQueue.Length + 12 + 2];
			base.GetEncodedState(encState);
			return encState;
		}
	}

	public virtual IMemoable Copy() {
		return new ShakeDigest(this);
	}

	public virtual void Reset(IMemoable other) {
		ShakeDigest d = (ShakeDigest)other;
		CopyIn(d);
	}
}
