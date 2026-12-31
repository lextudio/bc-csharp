namespace Org.BouncyCastle.Crypto.Signers;

using Org.BouncyCastle.Sharpen;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using ECAlgorithms = Org.BouncyCastle.Math.EC.ECAlgorithms;
using ECKeyGenerationParameters = Org.BouncyCastle.Crypto.Parameters.ECKeyGenerationParameters;
using ECKeyPairGenerator = Org.BouncyCastle.Crypto.Generators.ECKeyPairGenerator;
using ECKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECKeyParameters;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using ECPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPrivateKeyParameters;
using ECPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPublicKeyParameters;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IDsaExt = Org.BouncyCastle.Crypto.IDsaExt;
using IECConstants = Org.BouncyCastle.Math.EC.IECConstants;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>
/// EC-NR as described in IEEE 1363-2000 - a signature algorithm for Elliptic Curve which
/// also offers message recovery.
/// </summary>
public partial class ECNRSigner : IDsaExt {
	private bool forSigning;

	private ECKeyParameters key;

	private SecureRandom random;

	/// <summary>Initialise the signer.</summary>
	/// <param name="forSigning">
	/// true if we are generating a signature, false
	/// for verification or if we want to use the signer for message recovery.
	/// </param>
	/// <param name="param">key parameters for signature generation.</param>
	public virtual void Init(bool forSigning, ICipherParameters param) {
		this.forSigning = forSigning;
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
		CryptoServicesRegistrar.CheckConstraints(Utils.GetDefaultProperties("ECNR", key, forSigning));
	}

	public virtual BigInteger Order {
		get {
			return key.Parameters.N;
		}
	}

	// Section 7.2.5 ECSP-NR, pg 34
	/// <summary>
	/// generate a signature for the given message using the key we were
	/// initialised with.  Generally, the order of the curve should be at
	/// least as long as the hash of the message of interest, and with
	/// ECNR it *must* be at least as long.
	/// </summary>
	/// <param name="digest">the digest to be signed.</param>
	/// <exception cref="DataLengthException">if the digest is longer than the key allows</exception>
	public virtual BigInteger[] GenerateSignature(byte[] digest) {
		if (!this.forSigning) {
			throw new System.InvalidOperationException("not initialised for signing");
		}
		BigInteger n = Order;
		BigInteger e = new BigInteger(1, digest);
		ECPrivateKeyParameters privKey = (ECPrivateKeyParameters)key;
		if (e.CompareTo(n) >= 0) {
			throw new DataLengthException("input too large for ECNR key");
		}
		BigInteger r = null;
		BigInteger s = null;
		AsymmetricCipherKeyPair tempPair;
		do {
			// generate another, but very temporary, key pair using
			// the same EC parameters
			ECKeyPairGenerator keyGen = new ECKeyPairGenerator();
			keyGen.Init(new ECKeyGenerationParameters(privKey.Parameters, this.random));
			tempPair = keyGen.GenerateKeyPair();
			//    BigInteger Vx = tempPair.getPublic().getW().getAffineX();
			ECPublicKeyParameters V = (ECPublicKeyParameters)tempPair.Public;
			// get temp's public key
			BigInteger Vx = V.Q.AffineXCoord.ToBigInteger();
			// get the point's x coordinate
			r = Vx.Add(e).Mod(n);
		} while (r.Equals(IECConstants.Zero));
		// generate s
		BigInteger x = privKey.D;
		// private key value
		BigInteger u = ((ECPrivateKeyParameters)tempPair.Private).D;
		// temp's private key value
		// the secret x and the ephemeral u are kept off BigInteger.mod, whose cost follows the quotient; x is in [1, n-1] by validatePrivateScalar, u comes from a generated key pair and r is reduced and non-zero, and n is odd
		s = BigIntegers.ModSubtract(n, u, BigIntegers.ModMult(n, r, x));
		BigInteger[] res = new BigInteger[2];
		res[0] = r;
		res[1] = s;
		return res;
	}

	// Section 7.2.6 ECVP-NR, pg 35
	/// <summary>
	/// return true if the value r and s represent a signature for the
	/// message passed in. Generally, the order of the curve should be at
	/// least as long as the hash of the message of interest, and with
	/// ECNR, it *must* be at least as long.  But just in case the signer
	/// applied mod(n) to the longer digest, this implementation will
	/// apply mod(n) during verification.
	/// </summary>
	/// <param name="digest">the digest to be verified.</param>
	/// <param name="r">the r value of the signature.</param>
	/// <param name="s">the s value of the signature.</param>
	/// <exception cref="DataLengthException">if the digest is longer than the key allows</exception>
	public virtual bool VerifySignature(byte[] digest, BigInteger r, BigInteger s) {
		if (this.forSigning) {
			throw new System.InvalidOperationException("not initialised for verifying");
		}
		ECPublicKeyParameters pubKey = (ECPublicKeyParameters)key;
		BigInteger n = pubKey.Parameters.N;
		int nBitLength = n.BitLength();
		BigInteger e = new BigInteger(1, digest);
		int eBitLength = e.BitLength();
		if (eBitLength > nBitLength) {
			throw new DataLengthException("input too large for ECNR key.");
		}
		BigInteger t = ExtractT(pubKey, r, s);
		return t != null && t.Equals(e.Mod(n));
	}

	/// <summary>
	/// Returns the data used for the signature generation, assuming the public key passed
	/// to init() is correct.
	/// </summary>
	/// <returns>null if r and s are not valid.</returns>
	public virtual byte[] GetRecoveredMessage(BigInteger r, BigInteger s) {
		if (this.forSigning) {
			throw new System.InvalidOperationException("not initialised for verifying/recovery");
		}
		BigInteger t = ExtractT((ECPublicKeyParameters)key, r, s);
		if (t != null) {
			return BigIntegers.AsUnsignedByteArray(t);
		}
		return null;
	}

	private BigInteger ExtractT(ECPublicKeyParameters pubKey, BigInteger r, BigInteger s) {
		BigInteger n = pubKey.Parameters.N;
		// r in the range [1,n-1]
		if (r.CompareTo(IECConstants.One) < 0 || r.CompareTo(n) >= 0) {
			return null;
		}
		// s in the range [0,n-1]           NB: ECNR spec says 0
		if (s.CompareTo(IECConstants.Zero) < 0 || s.CompareTo(n) >= 0) {
			return null;
		}
		// compute P = sG + rW
		ECPoint G = pubKey.Parameters.G;
		ECPoint W = pubKey.Q;
		// calculate P using Bouncy math
		ECPoint P = ECAlgorithms.SumOfTwoMultiplies(G, s, W, r).Normalize();
		// components must be bogus.
		if (P.IsInfinity) {
			return null;
		}
		BigInteger x = P.AffineXCoord.ToBigInteger();
		return r.Subtract(x).Mod(n);
	}
}
