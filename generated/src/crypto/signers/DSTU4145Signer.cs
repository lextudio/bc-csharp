namespace Org.BouncyCastle.Crypto.Signers;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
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
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>DSTU 4145-2002</summary>
/// <remarks>National Ukrainian standard of digital signature based on elliptic curves (DSTU 4145-2002).</remarks>
public partial class Dstu4145Signer : IDsaExt {
	private static readonly BigInteger ONE = BigInteger.ValueOf(1);

	private ECKeyParameters key;

	private SecureRandom random;

	public virtual void Init(bool forSigning, ICipherParameters param) {
		if (forSigning) {
			SecureRandom providedRandom = null;
			if (param is ParametersWithRandom) {
				ParametersWithRandom rParam = (ParametersWithRandom)param;
				providedRandom = rParam.Random;
				param = rParam.Parameters;
			}
			this.key = (ECPrivateKeyParameters)param;
			this.random = CryptoServicesRegistrar.GetSecureRandom(providedRandom);
		}
		else {
			this.key = (ECPublicKeyParameters)param;
			this.random = null;
		}
		CryptoServicesRegistrar.CheckConstraints(Utils.GetDefaultProperties("DSTU4145", key, forSigning));
	}

	public virtual BigInteger Order {
		get {
			return key.Parameters.N;
		}
	}

	public virtual BigInteger[] GenerateSignature(byte[] message) {
		ECDomainParameters ec = key.Parameters;
		ECCurve curve = ec.Curve;
		ECFieldElement h = Hash2FieldElement(curve, message);
		if (h.IsZero) {
			h = curve.FromBigInteger(ONE);
		}
		BigInteger n = ec.N;
		BigInteger e;
		BigInteger r;
		BigInteger s;
		ECFieldElement Fe;
		ECFieldElement y;
		BigInteger d = ((ECPrivateKeyParameters)key).D;
		IECMultiplier basePointMultiplier = CreateBasePointMultiplier();
		do {
			do {
				do {
					e = BigIntegers.CreateRandomInRange(BigInteger.ONE, n.Subtract(BigInteger.ONE), random);
					Fe = basePointMultiplier.Multiply(ec.G, e).Normalize().AffineXCoord;
				} while (Fe.IsZero);
				y = h.Multiply(Fe);
				r = FieldElement2Integer(n, y);
			} while (r.Signum() == 0);
			// the secret d and ephemeral e are kept off BigInteger.mod, whose cost follows the quotient; d is in [1, n-1] by validatePrivateScalar, e is drawn in that range and r is truncated below 2^(n.bitLength()-1), and n is odd
			s = BigIntegers.ModAdd(n, BigIntegers.ModMult(n, r, d), e);
		} while (s.Signum() == 0);
		return new BigInteger[] { r, s };
	}

	public virtual bool VerifySignature(byte[] message, BigInteger r, BigInteger s) {
		if (r.Signum() <= 0 || s.Signum() <= 0) {
			return false;
		}
		ECDomainParameters parameters = key.Parameters;
		BigInteger n = parameters.N;
		if (r.CompareTo(n) >= 0 || s.CompareTo(n) >= 0) {
			return false;
		}
		ECCurve curve = parameters.Curve;
		ECFieldElement h = Hash2FieldElement(curve, message);
		if (h.IsZero) {
			h = curve.FromBigInteger(ONE);
		}
		ECPoint R = ECAlgorithms.SumOfTwoMultiplies(parameters.G, s, ((ECPublicKeyParameters)key).Q, r).Normalize();
		// components must be bogus.
		if (R.IsInfinity) {
			return false;
		}
		ECFieldElement y = h.Multiply(R.AffineXCoord);
		return FieldElement2Integer(n, y).CompareTo(r) == 0;
	}

	protected virtual IECMultiplier CreateBasePointMultiplier() {
		return new FixedPointCombMultiplier();
	}

	private static ECFieldElement Hash2FieldElement(ECCurve curve, byte[] hash) {
		byte[] data = Arrays.Reverse(hash);
		return curve.FromBigInteger(Truncate(new BigInteger(1, data), curve.FieldSize));
	}

	private static BigInteger FieldElement2Integer(BigInteger n, ECFieldElement fe) {
		return Truncate(fe.ToBigInteger(), n.BitLength() - 1);
	}

	private static BigInteger Truncate(BigInteger x, int bitLength) {
		if (x.BitLength() > bitLength) {
			x = x.Mod(ONE.ShiftLeft(bitLength));
		}
		return x;
	}
}
