namespace Org.BouncyCastle.Crypto.Signers;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using ECAlgorithms = Org.BouncyCastle.Math.EC.ECAlgorithms;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECDomainParameters = Org.BouncyCastle.Crypto.Parameters.ECDomainParameters;
using ECFieldElement = Org.BouncyCastle.Math.EC.ECFieldElement;
using ECKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECKeyParameters;
using IECMultiplier = Org.BouncyCastle.Math.EC.Multiplier.IECMultiplier;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using ECPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPrivateKeyParameters;
using ECPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPublicKeyParameters;
using FixedPointCombMultiplier = Org.BouncyCastle.Math.EC.Multiplier.FixedPointCombMultiplier;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IDsaExt = Org.BouncyCastle.Crypto.IDsaExt;
using IECConstants = Org.BouncyCastle.Math.EC.IECConstants;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>EC-DSA as described in X9.62</summary>
public partial class ECDsaSigner : IECConstants, IDsaExt {
	private readonly IDsaKCalculator kCalculator;

	private ECKeyParameters key;

	private SecureRandom random;

	/// <summary>Default configuration, random K values.</summary>
	public ECDsaSigner() {
		this.kCalculator = new RandomDsaKCalculator();
	}

	/// <summary>Configuration with an alternate, possibly deterministic calculator of K.</summary>
	/// <param name="kCalculator">a K value calculator.</param>
	public ECDsaSigner(IDsaKCalculator kCalculator) {
		this.kCalculator = kCalculator;
	}

	public virtual void Init(bool forSigning, ICipherParameters param) {
		SecureRandom providedRandom = null;
		if (forSigning) {
			if (param is ParametersWithRandom) {
				ParametersWithRandom rParam = (ParametersWithRandom)param;
				this.key = (ECPrivateKeyParameters)rParam.Parameters;
				providedRandom = rParam.Random;
			}
			else {
				this.key = (ECPrivateKeyParameters)param;
			}
		}
		else {
			this.key = (ECPublicKeyParameters)param;
		}
		CryptoServicesRegistrar.CheckConstraints(Utils.GetDefaultProperties("ECDSA", key, forSigning));
		this.random = InitSecureRandom(forSigning && !kCalculator.IsDeterministic, providedRandom);
	}

	public virtual BigInteger Order {
		get {
			return key.Parameters.N;
		}
	}

	// 5.3 pg 28
	/// <summary>
	/// generate a signature for the given message using the key we were
	/// initialised with. For conventional DSA the message should be a SHA-1
	/// hash of the message of interest.
	/// </summary>
	/// <param name="message">the message that will be verified later.</param>
	public virtual BigInteger[] GenerateSignature(byte[] message) {
		ECDomainParameters ec = key.Parameters;
		BigInteger n = ec.N;
		// e is public, and calculateE can leave it past n, which modAdd below rejects rather than reduces
		BigInteger e = CalculateE(n, message).Mod(n);
		BigInteger d = ((ECPrivateKeyParameters)key).D;
		if (kCalculator.IsDeterministic) {
			kCalculator.Init(n, d, message);
		}
		else {
			kCalculator.Init(n, random);
		}
		BigInteger r;
		BigInteger s;
		IECMultiplier basePointMultiplier = CreateBasePointMultiplier();
		// 5.3.2
		do {
			BigInteger k;
			do {
				k = kCalculator.NextK();
				ECPoint p = basePointMultiplier.Multiply(ec.G, k).Normalize();
				// 5.3.3
				r = p.AffineXCoord.ToBigInteger().Mod(n);
			} while (r.Equals(IECConstants.Zero));
			// s = k^-1 * (e + d * r) mod n, with the secret d and k^-1 kept off BigInteger.mod, whose cost follows the quotient; d is in [1, n-1] by validatePrivateScalar, r is reduced and non-zero, and n is odd
			s = BigIntegers.ModMult(n, BigIntegers.ModOddInverse(n, k), BigIntegers.ModAdd(n, e, BigIntegers.ModMult(n, d, r)));
		} while (s.Equals(IECConstants.Zero));
		return new BigInteger[] { r, s };
	}

	// 5.4 pg 29
	/// <summary>
	/// return true if the value r and s represent a DSA signature for
	/// the passed in message (for standard DSA the message should be
	/// a SHA-1 hash of the real message to be verified).
	/// </summary>
	public virtual bool VerifySignature(byte[] message, BigInteger r, BigInteger s) {
		ECDomainParameters ec = key.Parameters;
		BigInteger n = ec.N;
		BigInteger e = CalculateE(n, message);
		// r in the range [1,n-1]
		if (r.CompareTo(IECConstants.One) < 0 || r.CompareTo(n) >= 0) {
			return false;
		}
		// s in the range [1,n-1]
		if (s.CompareTo(IECConstants.One) < 0 || s.CompareTo(n) >= 0) {
			return false;
		}
		BigInteger c = BigIntegers.ModOddInverseVar(n, s);
		BigInteger u1 = e.Multiply(c).Mod(n);
		BigInteger u2 = r.Multiply(c).Mod(n);
		ECPoint G = ec.G;
		ECPoint Q = ((ECPublicKeyParameters)key).Q;
		ECPoint point = ECAlgorithms.SumOfTwoMultiplies(G, u1, Q, u2);
		// components must be bogus.
		if (point.IsInfinity) {
			return false;
		}
		/*
		 * If possible, avoid normalizing the point (to save a modular inversion in the curve field).
		 *
		 * There are ~cofactor elements of the curve field that reduce (modulo the group order) to 'r'.
		 * If the cofactor is known and small, we generate those possible field values and project each
		 * of them to the same "denominator" (depending on the particular projective coordinates in use)
		 * as the calculated point.X. If any of the projected values matches point.X, then we have:
		 *     (point.X / Denominator mod p) mod n == r
		 * as required, and verification succeeds.
		 *
		 * Based on an original idea by Gregory Maxwell (https://github.com/gmaxwell), as implemented in
		 * the libsecp256k1 project (https://github.com/bitcoin/secp256k1).
		 */
		ECCurve curve = point.Curve;
		if (curve != null) {
			BigInteger cofactor = curve.Cofactor;
			if (cofactor != null && cofactor.CompareTo(IECConstants.Eight) <= 0) {
				ECFieldElement D = GetDenominator(curve.CoordinateSystem, point);
				if (D != null && !D.IsZero) {
					ECFieldElement X = point.XCoord;
					while (curve.IsValidFieldElement(r)) {
						ECFieldElement R = curve.FromBigInteger(r).Multiply(D);
						if (R.Equals(X)) {
							return true;
						}
						r = r.Add(n);
					}
					return false;
				}
			}
		}
		BigInteger v = point.Normalize().AffineXCoord.ToBigInteger().Mod(n);
		return v.Equals(r);
	}

	protected virtual BigInteger CalculateE(BigInteger n, byte[] message) {
		int log2n = n.BitLength();
		int messageBitLength = message.Length * 8;
		BigInteger e = new BigInteger(1, message);
		if (log2n < messageBitLength) {
			e = e.ShiftRight(messageBitLength - log2n);
		}
		return e;
	}

	protected virtual IECMultiplier CreateBasePointMultiplier() {
		return new FixedPointCombMultiplier();
	}

	protected virtual ECFieldElement GetDenominator(int coordinateSystem, ECPoint p) {
		switch (coordinateSystem) {
		case ECCurve.CoordHomogeneous:
		case ECCurve.CoordLambdaProjective:
		case ECCurve.CoordSkewed:
			return p.GetZCoord(0);
		case ECCurve.CoordJacobian:
		case ECCurve.CoordJacobianChudnovsky:
		case ECCurve.CoordJacobianModified:
			return p.GetZCoord(0).Square();
		default:
			return null;
		}
	}

	protected virtual SecureRandom InitSecureRandom(bool needed, SecureRandom provided) {
		return needed ? CryptoServicesRegistrar.GetSecureRandom(provided) : null;
	}
}
