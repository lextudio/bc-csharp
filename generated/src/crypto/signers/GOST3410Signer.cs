namespace Org.BouncyCastle.Crypto.Signers;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using Gost3410KeyParameters = Org.BouncyCastle.Crypto.Parameters.Gost3410KeyParameters;
using Gost3410Parameters = Org.BouncyCastle.Crypto.Parameters.Gost3410Parameters;
using Gost3410PrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.Gost3410PrivateKeyParameters;
using Gost3410PublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.Gost3410PublicKeyParameters;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IDsaExt = Org.BouncyCastle.Crypto.IDsaExt;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>GOST R 34.10-94 Signature Algorithm</summary>
public partial class Gost3410Signer : IDsaExt {
	internal Gost3410KeyParameters key;

	internal SecureRandom random;

	public virtual void Init(bool forSigning, ICipherParameters param) {
		if (forSigning) {
			SecureRandom providedRandom = null;
			if (param is ParametersWithRandom) {
				ParametersWithRandom withRandom = (ParametersWithRandom)param;
				providedRandom = withRandom.Random;
				param = withRandom.Parameters;
			}
			this.key = (Gost3410PrivateKeyParameters)param;
			this.random = CryptoServicesRegistrar.GetSecureRandom(providedRandom);
		}
		else {
			this.key = (Gost3410PublicKeyParameters)param;
			this.random = null;
		}
		CryptoServicesRegistrar.CheckConstraints(Utils.GetDefaultProperties("GOST3410", key, forSigning));
	}

	public virtual BigInteger Order {
		get {
			return key.Parameters.Q;
		}
	}

	/// <summary>
	/// generate a signature for the given message using the key we were
	/// initialised with. For conventional GOST3410 the message should be a GOST3411
	/// hash of the message of interest.
	/// </summary>
	/// <param name="message">the message that will be verified later.</param>
	public virtual BigInteger[] GenerateSignature(byte[] message) {
		byte[] mRev = Arrays.Reverse(message);
		// conversion is little-endian
		Gost3410Parameters @params = key.Parameters;
		// m is public, and the digest can exceed q, which modMult below rejects rather than reduces
		BigInteger m = (new BigInteger(1, mRev)).Mod(@params.Q);
		// GOST R 34.10-94, as RFC 5832 for 2001: m = 0 becomes 1, otherwise s = x * r and the key is s * r^-1
		if (m.Signum() == 0) {
			m = BigIntegers.One;
		}
		BigInteger k;
		do {
			k = BigIntegers.CreateRandomBigInteger(@params.Q.BitLength(), random);
		} while (k.Signum() == 0 || k.CompareTo(@params.Q) >= 0);
		// the randomizer conceals timing information related to k, which is what s below would
		// give up the private key from if it leaked. a has order q by construction, so a^q = 1
		// (mod p) and adding a multiple of q to k leaves r alone - the same randomizer DSASigner
		// applies to its own k.
		BigInteger blindedK = BigIntegers.CreateBlindedExponent(k, @params.Q, random);
		BigInteger r = @params.A.ModPow(blindedK, @params.P).Mod(@params.Q);
		// the secret x and nonce k are kept off BigInteger.mod, whose cost follows the quotient; x is in [1, q-1] by GOST3410PrivateKeyParameters, k is drawn below q above, r is reduced, and q is prime and so odd
		BigInteger s = BigIntegers.ModAdd(@params.Q, BigIntegers.ModMult(@params.Q, k, m), BigIntegers.ModMult(@params.Q, ((Gost3410PrivateKeyParameters)key).X, r));
		BigInteger[] res = new BigInteger[2];
		res[0] = r;
		res[1] = s;
		return res;
	}

	/// <summary>
	/// return true if the value r and s represent a GOST3410 signature for
	/// the passed in message for standard GOST3410 the message should be a
	/// GOST3411 hash of the real message to be verified.
	/// </summary>
	public virtual bool VerifySignature(byte[] message, BigInteger r, BigInteger s) {
		byte[] mRev = Arrays.Reverse(message);
		// conversion is little-endian
		Gost3410Parameters @params = key.Parameters;
		// as on signing, m is reduced and m = 0 becomes 1, so (r = 1, any s) no longer verifies over such a digest
		BigInteger m = (new BigInteger(1, mRev)).Mod(@params.Q);
		if (m.Signum() == 0) {
			m = BigIntegers.One;
		}
		BigInteger zero = BigInteger.ValueOf(0);
		if (zero.CompareTo(r) >= 0 || @params.Q.CompareTo(r) <= 0) {
			return false;
		}
		if (zero.CompareTo(s) >= 0 || @params.Q.CompareTo(s) <= 0) {
			return false;
		}
		BigInteger v = m.ModPow(@params.Q.Subtract(new BigInteger("2")), @params.Q);
		BigInteger z1 = s.Multiply(v).Mod(@params.Q);
		BigInteger z2 = (@params.Q.Subtract(r)).Multiply(v).Mod(@params.Q);
		z1 = @params.A.ModPow(z1, @params.P);
		z2 = ((Gost3410PublicKeyParameters)key).Y.ModPow(z2, @params.P);
		BigInteger u = z1.Multiply(z2).Mod(@params.P).Mod(@params.Q);
		return u.Equals(r);
	}
}
