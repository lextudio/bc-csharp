namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using Sm9Curve = Org.BouncyCastle.Math.EC.Sm9.Sm9Curve;
using Sm9Sm3 = Org.BouncyCastle.Crypto.Generators.Sm9Sm3;

/// <summary>
/// The steps the SM9 KGC's signature and encryption key derivations share (GM/T 0044.2-2016 5.3,
/// GM/T 0044.4-2016 5.3): the width the master scalar is encoded at, and the user-key scalar
/// t2 = s * t1^-1 mod N with t1 = H1(ID || hid, N) + s, for the master secret s. Held once so that
/// the constant-time treatment of s cannot drift between the two master-key classes.
/// </summary>
internal sealed partial class Sm9KeyDerivation {
	private Sm9KeyDerivation() {
	}

	/// <summary>t2 = s * (H1(identity || hid, N) + s)^-1 mod N for the master secret s.</summary>
	/// <param name="regenerate">
	/// the message to report t1 = 0 with, the case in which the master key has to
	///                   be regenerated for this identity.
	/// </param>
	/// <remarks>
	/// Every step touches s, so each avoids the variable-time BigInteger arithmetic: modAdd for the
	/// sum, modOddInverse rather than modInverse, and modMult for the product. N is the group order
	/// and so is odd, h1 returns a value in [1, N-1] and the master-key constructors pin s to
	/// [1, N-1], so both stay inside the [0, N) contract those helpers require. The identity is
	/// public and supplied by the caller, so a reduction whose cost varied with the sum or the
	/// product would answer a question about s once per identity served, and those answers combine.
	/// </remarks>
	internal static BigInteger T2(BigInteger s, byte[] identity, byte hid, string regenerate) {
		BigInteger n = Sm9Curve.N;
		BigInteger t1 = BigIntegers.ModAdd(n, Sm9Sm3.H1(Arrays.Append(identity, hid), n), s);
		if (t1.Signum() == 0) {
			throw new System.InvalidOperationException(regenerate);
		}
		return BigIntegers.ModMult(n, s, BigIntegers.ModOddInverse(n, t1));
	}

	/// <summary>
	/// The master scalar is written as exactly 32 big-endian bytes by the master keys'
	/// <c>getEncoded()</c>, and only that is read back: a shorter or longer input names the same
	/// value through several encodings, and the range check on the scalar catches neither. The JCE
	/// KeyFactory path already required the exact length; the lightweight API it wraps did not.
	/// </summary>
	internal static void CheckScalarEncoding(byte[] enc) {
		if (enc.Length != 32) {
			throw new System.ArgumentException("SM9 master private key must be 32 bytes");
		}
	}
}
