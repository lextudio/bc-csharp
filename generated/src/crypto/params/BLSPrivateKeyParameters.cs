namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using Bls12_381G1 = Org.BouncyCastle.Crypto.Bls.Bls12_381G1;
using Nat = Org.BouncyCastle.Math.Raw.Nat;

/// <summary>
/// Private-key parameters for a BLS signature scheme. The underlying secret
/// is an integer in <c>[1, r - 1]</c>, where r is the suite's G1 / G2
/// subgroup order.
/// </summary>
/// <remarks>
/// The secret is held as its 32-byte big-endian encoding, which the signer and
/// key generator pass to the constant-time multiplications directly; it becomes
/// a <c>BigInteger</c>, whose arithmetic and representation are not constant
/// time, only if <see cref="BlsPrivateKeyParameters.Secret"/> is called or the key was built from one.
/// </remarks>
public partial class BlsPrivateKeyParameters : BlsKeyParameters {
	private static readonly int[] R = ((int[])(object)Nat.FromBigInteger(256, Bls12_381G1.Order));

	private readonly byte[] sk;

	/// <summary>Build the key from the secret scalar, which must be in [1, r - 1].</summary>
	/// <remarks>Deprecated. use <see cref="BlsPrivateKeyParameters"/> with the key's 32-byte encoding.</remarks>
	public BlsPrivateKeyParameters(BlsParameters @params, BigInteger sk) : base(true, @params) {
		if (sk == null || sk.Signum() <= 0 || sk.CompareTo(Bls12_381G1.Order) >= 0) {
			throw new System.ArgumentException("invalid BLS secret key");
		}
		this.sk = BigIntegers.AsUnsignedByteArray(32, sk);
	}

	/// <summary>
	/// Build the key from its 32-byte big-endian encoding, as returned by
	/// <see cref="BlsPrivateKeyParameters.GetEncoded"/> or <c>BLS12_381BasicScheme.keyGenEncoded</c>. The
	/// encoding is copied, and checked to be in [1, r - 1] without converting
	/// it to a <c>BigInteger</c>.
	/// </summary>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the encoding is not 32 bytes or not in [1, r - 1].</remarks>
	public BlsPrivateKeyParameters(BlsParameters @params, byte[] encoding) : base(true, @params) {
		if (encoding == null || encoding.Length != 32 || !IsValid(encoding)) {
			throw new System.ArgumentException("invalid BLS secret key");
		}
		this.sk = Arrays.Clone(encoding);
	}

	// whether the 32 big-endian bytes are in [1, r - 1], every limb examined
	private static bool IsValid(byte[] b) {
		int[] k = new int[8];
		for (int i = 0; i < 32; ++i) {
			int j = 31 - i;
			k[j >>> 2] |= (b[i] & 0xFF) << ((j & 3) << 3);
		}
		int d = 0;
		for (int i = 0; i < 8; ++i) {
			d |= k[i];
		}
		bool valid = (Nat.LessThan(8, (uint[])(object)(k), (uint[])(object)(R)) & ((d | -d) >> 31)) != 0;
		Arrays.Fill(k, 0);
		return valid;
	}

	/// <value>
	/// the BLS secret scalar, as a new <c>BigInteger</c>; for use with
	/// the constant-time multiplications prefer <see cref="BlsPrivateKeyParameters.GetEncoded"/>.
	/// </value>
	/// <remarks>
	/// Deprecated. use <see cref="BlsPrivateKeyParameters.GetEncoded"/>, the 32-byte encoding the constant-time operations take.
	/// </remarks>
	public virtual BigInteger Secret {
		get {
			return new BigInteger(1, sk);
		}
	}

	/// <returns>
	/// the canonical 32-byte big-endian encoding of the secret
	/// scalar, matching the <c>sk_to_lebytes</c>/<c>os2ip</c> convention
	/// used by draft-irtf-cfrg-bls-signature <c>KeyGen</c>; a copy, which the
	/// caller may clear after use.
	/// </returns>
	public virtual byte[] GetEncoded() {
		return Arrays.Clone(sk);
	}
}
