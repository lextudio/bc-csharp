namespace Org.BouncyCastle.Crypto.Signers;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using ECAlgorithms = Org.BouncyCastle.Math.EC.ECAlgorithms;
using ECDomainParameters = Org.BouncyCastle.Crypto.Parameters.ECDomainParameters;
using ECKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECKeyParameters;
using ECMultiplier = Org.BouncyCastle.Math.EC.Multiplier.ECMultiplier;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using ECPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPrivateKeyParameters;
using ECPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPublicKeyParameters;
using FixedPointCombMultiplier = Org.BouncyCastle.Math.EC.Multiplier.FixedPointCombMultiplier;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IDsaExt = Org.BouncyCastle.Crypto.IDsaExt;
using IECConstants = Org.BouncyCastle.Math.EC.IECConstants;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/*
 * GOST R 34.10-2001 and GOST R 34.10-2012 Signature Algorithm
 */
public partial class ECGost3410Signer : IDsaExt {
	internal ECKeyParameters key;

	internal SecureRandom random;

	public virtual void Init(bool forSigning, ICipherParameters param) {
		if (forSigning) {
			SecureRandom providedRandom = null;
			if (param is ParametersWithRandom) {
				ParametersWithRandom withRandom = (ParametersWithRandom)param;
				providedRandom = withRandom.Random;
				param = withRandom.Parameters;
			}
			this.key = (ECPrivateKeyParameters)param;
			this.random = CryptoServicesRegistrar.GetSecureRandom(providedRandom);
		}
		else {
			this.key = (ECPublicKeyParameters)param;
			this.random = null;
		}
		CryptoServicesRegistrar.CheckConstraints(Utils.GetDefaultProperties("ECGOST3410", key, forSigning));
	}

	public virtual BigInteger Order {
		get {
			return key.Parameters.N;
		}
	}

	/*
	 * generate a signature for the given message using the key we were
	 * initialised with. For conventional GOST3410 the message should be a GOST3411
	 * hash of the message of interest.
	 *
	 * @param message the message that will be verified later.
	 */
	public virtual BigInteger[] GenerateSignature(byte[] message) {
		byte[] mRev = Arrays.Reverse(message);
		// conversion is little-endian
		ECDomainParameters ec = key.Parameters;
		BigInteger n = ec.N;
		// e is public, and the digest can exceed n, which modMult below rejects rather than reduces
		BigInteger e = (new BigInteger(1, mRev)).Mod(n);
		// RFC 7091 / RFC 5832 sec. 6.1 step 2: e = 0 becomes 1, otherwise s = d * r and the key is s * r^-1
		if (e.Signum() == 0) {
			e = IECConstants.ONE;
		}
		BigInteger d = ((ECPrivateKeyParameters)key).D;
		BigInteger r;
		BigInteger s;
		ECMultiplier basePointMultiplier = CreateBasePointMultiplier();
		do {
			BigInteger k;
			do {
				do {
					k = BigIntegers.CreateRandomBigInteger(n.BitLength(), random);
				} while (k.Equals(IECConstants.ZERO) || k.CompareTo(n) >= 0);
				ECPoint p = basePointMultiplier.Multiply(ec.G, k).Normalize();
				r = p.AffineXCoord.ToBigInteger().Mod(n);
			} while (r.Equals(IECConstants.ZERO));
			// the secret d and nonce k are kept off BigInteger.mod, whose cost follows the quotient; d is in [1, n-1] by validatePrivateScalar, k is now redrawn until it is below n, r is reduced, and n is odd
			s = BigIntegers.ModAdd(n, BigIntegers.ModMult(n, k, e), BigIntegers.ModMult(n, d, r));
		} while (s.Equals(IECConstants.ZERO));
		return new BigInteger[] { r, s };
	}

	/*
	 * return true if the value r and s represent a GOST3410 signature for
	 * the passed in message (for standard GOST3410 the message should be
	 * a GOST3411 hash of the real message to be verified).
	 */
	public virtual bool VerifySignature(byte[] message, BigInteger r, BigInteger s) {
		byte[] mRev = Arrays.Reverse(message);
		// conversion is little-endian
		BigInteger n = key.Parameters.N;
		// RFC 7091 / RFC 5832 sec. 6.2 step 3: as on signing, e is reduced and e = 0 becomes 1
		BigInteger e = (new BigInteger(1, mRev)).Mod(n);
		if (e.Signum() == 0) {
			e = IECConstants.ONE;
		}
		// r in the range [1,n-1]
		if (r.CompareTo(IECConstants.ONE) < 0 || r.CompareTo(n) >= 0) {
			return false;
		}
		// s in the range [1,n-1]
		if (s.CompareTo(IECConstants.ONE) < 0 || s.CompareTo(n) >= 0) {
			return false;
		}
		BigInteger v = BigIntegers.ModOddInverseVar(n, e);
		BigInteger z1 = s.Multiply(v).Mod(n);
		BigInteger z2 = (n.Subtract(r)).Multiply(v).Mod(n);
		ECPoint G = key.Parameters.G;
		// P
		ECPoint Q = ((ECPublicKeyParameters)key).Q;
		ECPoint point = ECAlgorithms.SumOfTwoMultiplies(G, z1, Q, z2).Normalize();
		// components must be bogus.
		if (point.IsInfinity) {
			return false;
		}
		BigInteger R = point.AffineXCoord.ToBigInteger().Mod(n);
		return R.Equals(r);
	}

	protected virtual ECMultiplier CreateBasePointMultiplier() {
		return new FixedPointCombMultiplier();
	}
}
