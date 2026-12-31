namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using BitsOfSecurityConstraint = Org.BouncyCastle.Crypto.Constraints.BitsOfSecurityConstraint;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using IMemoable = Org.BouncyCastle.Utilities.IMemoable;
using ISavableDigest = Org.BouncyCastle.Crypto.ISavableDigest;

/// <summary>
/// implementation of SHA-3 based on following KeccakNISTInterface.c from https://keccak.noekeon.org/
/// </summary>
/// <remarks>
/// <para>
/// Following the naming conventions used in the C source code to enable easy review of the implementation.
/// </para>
/// <para>
/// Note: the 224-bit variant provides 112 bits of security (NIST IR 8547, Table 8) and is
/// disallowed under SP 800-131A after 2030. A
/// <see cref="BitsOfSecurityConstraint"/> of 128 refuses it.
/// </para>
/// </remarks>
public partial class Sha3Digest : KeccakDigest, ISavableDigest {
	private static int CheckBitLength(int bitLength) {
		switch (bitLength) {
		case 224:
		case 256:
		case 384:
		case 512:
			return bitLength;
		default:
			throw new System.ArgumentException("'bitLength' " + bitLength + " not supported for SHA-3");
		}
	}

	public Sha3Digest() : this(256, CryptoServicePurpose.Any) {
	}

	public Sha3Digest(CryptoServicePurpose purpose) : this(256, purpose) {
	}

	public Sha3Digest(int bitLength) : base(CheckBitLength(bitLength), CryptoServicePurpose.Any) {
	}

	public Sha3Digest(int bitLength, CryptoServicePurpose purpose) : base(CheckBitLength(bitLength), purpose) {
	}

	public Sha3Digest(byte[] encodedState) : base(encodedState) {
	}

	public Sha3Digest(Sha3Digest source) : base(source) {
	}

	public override string AlgorithmName {
		get {
			return "SHA3-" + fixedOutputLength;
		}
	}

	public override int DoFinal(byte[] @out, int outOff) {
		AbsorbBits(0x02, 2);
		return base.DoFinal(@out, outOff);
	}

	/*
	 * TODO Possible API change to support partial-byte suffixes.
	 */
	protected override int DoFinal(byte[] @out, int outOff, byte partialByte, int partialBits) {
		if (partialBits < 0 || partialBits > 7) {
			throw new System.ArgumentException("'partialBits' must be in the range [0,7]");
		}
		int finalInput = ((sbyte)partialByte & ((1 << partialBits) - 1)) | (0x02 << partialBits);
		int finalBits = partialBits + 2;
		if (finalBits >= 8) {
			Absorb((byte)finalInput);
			finalBits -= 8;
			finalInput >>>= 8;
		}
		return base.DoFinal(@out, outOff, (byte)finalInput, finalBits);
	}

	public virtual byte[] EncodedState {
		get {
			byte[] encState = new byte[state.Length * 8 + dataQueue.Length + 12 + 2];
			base.GetEncodedState(encState);
			return encState;
		}
	}

	public virtual IMemoable Copy() {
		return new Sha3Digest(this);
	}

	public virtual void Reset(IMemoable other) {
		Sha3Digest d = (Sha3Digest)other;
		CopyIn(d);
	}
}
