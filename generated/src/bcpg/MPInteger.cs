namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;

/// <summary>a multiple precision integer</summary>
public partial class MPInteger : BcpgObject {
	private readonly BigInteger value;

	public MPInteger(BcpgInputStream @in) {
		/*
		 * TODO RFC 9580 3.2. When parsing an MPI in a version 6 Key, Signature, or Public Key Encrypted
		 * Session Key (PKESK) packet, the implementation MUST check that the encoded length matches the
		 * length starting from the most significant non-zero bit; if it doesn't match, reject the packet as
		 * malformed.
		 */
		bool validateLength = false;
		this.value = ReadMPI(@in, validateLength);
	}

	public MPInteger(BigInteger value) {
		if (value == null || value.Signum() < 0) {
			throw new System.ArgumentException("value must not be null, or negative");
		}
		this.value = value;
	}

	public virtual BigInteger Value {
		get {
			return value;
		}
	}

	public override void Encode(BcpgOutputStream @out) {
		StreamUtilities.Write2OctetLength(@out, value.BitLength());
		BigIntegers.WriteUnsignedByteArray(@out, value);
	}

	private static BigInteger ReadMPI(BcpgInputStream @in, bool validateLength) {
		int bitLength = StreamUtilities.Read2OctetLength(@in);
		int byteLength = (bitLength + 7) / 8;
		byte[] bytes = new byte[byteLength];
		@in.ReadFully(bytes);
		BigInteger n = new BigInteger(1, bytes);
		if (validateLength && n.BitLength() != bitLength) {
			throw new System.IO.IOException("malformed MPI");
		}
		return n;
	}
}
