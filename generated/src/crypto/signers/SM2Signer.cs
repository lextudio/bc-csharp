namespace Org.BouncyCastle.Crypto.Signers;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using CryptoException = Org.BouncyCastle.Crypto.CryptoException;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using ECAlgorithms = Org.BouncyCastle.Math.EC.ECAlgorithms;
using ECDomainParameters = Org.BouncyCastle.Crypto.Parameters.ECDomainParameters;
using ECFieldElement = Org.BouncyCastle.Math.EC.ECFieldElement;
using ECKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECKeyParameters;
using IECMultiplier = Org.BouncyCastle.Math.EC.Multiplier.IECMultiplier;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using ECPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPrivateKeyParameters;
using ECPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPublicKeyParameters;
using FixedPointCombMultiplier = Org.BouncyCastle.Math.EC.Multiplier.FixedPointCombMultiplier;
using Hex = Org.BouncyCastle.Utilities.Encoders.Hex;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using IECConstants = Org.BouncyCastle.Math.EC.IECConstants;
using ISigner = Org.BouncyCastle.Crypto.ISigner;
using NullDigest = Org.BouncyCastle.Crypto.Digests.NullDigest;
using ParametersWithID = Org.BouncyCastle.Crypto.Parameters.ParametersWithID;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using SM3Digest = Org.BouncyCastle.Crypto.Digests.SM3Digest;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>The SM2 Digital Signature algorithm.</summary>
public partial class SM2Signer : ISigner, IECConstants {
	private static readonly Logger LOG = Logger.GetLogger((typeof(SM2Signer)).GetName());

	internal sealed partial class State {
		internal const int UNINITIALIZED = 0;

		internal const int INIT = 1;

		internal const int DATA = 2;
	}

	private readonly IDsaKCalculator kCalculator = new RandomDsaKCalculator();

	private readonly IDigest digest;

	private readonly IDsaEncoding encoding;

	private int state = SM2Signer.State.UNINITIALIZED;

	private ECDomainParameters ecParams;

	private ECPoint pubPoint;

	private ECKeyParameters ecKey;

	private byte[] z;

	public SM2Signer() : this(StandardDsaEncoding.Instance, new SM3Digest()) {
	}

	public SM2Signer(IDigest digest) : this(StandardDsaEncoding.Instance, digest) {
	}

	public SM2Signer(IDsaEncoding encoding) {
		this.encoding = encoding;
		this.digest = new SM3Digest();
	}

	public SM2Signer(IDsaEncoding encoding, IDigest digest) {
		this.encoding = encoding;
		this.digest = digest;
	}

	public virtual void Init(bool forSigning, ICipherParameters param) {
		ICipherParameters baseParam;
		byte[] userID;
		if (param is ParametersWithID) {
			baseParam = ((ParametersWithID)param).Parameters;
			userID = ((ParametersWithID)param).ID;
			// The length in bits must be expressible in two bytes
			if (userID.Length >= 8192) {
				throw new System.ArgumentException("SM2 user ID must be less than 2^16 bits long");
			}
		}
		else {
			baseParam = param;
			// the default value, string value is "1234567812345678"
			userID = Hex.DecodeStrict("31323334353637383132333435363738");
		}
		if (forSigning) {
			SecureRandom random = null;
			if (baseParam is ParametersWithRandom) {
				ParametersWithRandom withRandom = (ParametersWithRandom)baseParam;
				baseParam = withRandom.Parameters;
				random = withRandom.Random;
			}
			ECPrivateKeyParameters ecPrivateKey = (ECPrivateKeyParameters)baseParam;
			ecKey = ecPrivateKey;
			ecParams = ecPrivateKey.Parameters;
			BigInteger d = ecPrivateKey.D;
			BigInteger n = ecParams.N;
			if (d.CompareTo(IECConstants.One) < 0 || d.CompareTo(n.Subtract(IECConstants.One)) >= 0) {
				throw new System.ArgumentException("SM2 private key out of range");
			}
			kCalculator.Init(n, CryptoServicesRegistrar.GetSecureRandom(random));
			pubPoint = CreateBasePointMultiplier().Multiply(ecParams.G, d).Normalize();
		}
		else {
			ECPublicKeyParameters ecPublicKey = (ECPublicKeyParameters)baseParam;
			ecKey = ecPublicKey;
			ecParams = ecPublicKey.Parameters;
			pubPoint = ecPublicKey.Q;
		}
		CryptoServicesRegistrar.CheckConstraints(Utils.GetDefaultProperties("ECNR", ecKey, forSigning));
		digest.Reset();
		z = GetZ(userID);
		this.state = SM2Signer.State.INIT;
	}

	public virtual void Update(byte b) {
		CheckData();
		digest.Update(b);
	}

	public virtual void BlockUpdate(byte[] @in, int off, int len) {
		CheckData();
		digest.BlockUpdate(@in, off, len);
	}

	public virtual bool VerifySignature(byte[] signature) {
		CheckData();
		try {
			BigInteger[] rs = encoding.Decode(ecParams.N, signature);
			return VerifySignature(rs[0], rs[1]);
		}
		catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
			if (LOG.IsLoggable(Level.FINE)) {
				LOG.Log(Level.FINE, "SM2 signature verification failed due to exception", e);
			}
		}
		finally {
			Reset();
		}
		return false;
	}

	public virtual void Reset() {
		switch (state) {
		case SM2Signer.State.INIT:
			return;
		case SM2Signer.State.DATA:
			break;
		default:
			throw new System.InvalidOperationException("SM2Signer needs to be initialized");
		}
		digest.Reset();
		this.state = SM2Signer.State.INIT;
	}

	public virtual byte[] GenerateSignature() {
		CheckData();
		byte[] eHash = DigestDoFinal();
		BigInteger n = ecParams.N;
		BigInteger e = CalculateE(n, eHash);
		BigInteger d = ((ECPrivateKeyParameters)ecKey).D;
		BigInteger r;
		BigInteger s;
		IECMultiplier basePointMultiplier = CreateBasePointMultiplier();
		// 5.2.1 Draft RFC:  SM2 Public Key Algorithms
		do {
			BigInteger k;
			do {
				// A3
				k = kCalculator.NextK();
				// A4
				ECPoint p = basePointMultiplier.Multiply(ecParams.G, k).Normalize();
				// A5
				r = e.Add(p.AffineXCoord.ToBigInteger()).Mod(n);
			} while (r.Equals(IECConstants.Zero) || r.Add(k).Equals(n));
			// A6
			BigInteger dPlus1ModN = BigIntegers.ModOddInverse(n, d.Add(IECConstants.One));
			// the secret d and (1 + d)^-1 are kept off BigInteger.mod, whose cost follows the quotient; d is in [1, n-1] by validatePrivateScalar, k and r are reduced, and n is odd
			s = BigIntegers.ModSubtract(n, k, BigIntegers.ModMult(n, r, d));
			s = BigIntegers.ModMult(n, dPlus1ModN, s);
		} while (s.Equals(IECConstants.Zero));
		// A7
		try {
			return encoding.Encode(ecParams.N, r, s);
		}
		catch (System.Exception ex) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(ex)) {
			throw new CryptoException("unable to encode signature: " + ex.Message, ex);
		}
		finally {
			Reset();
		}
	}

	private bool VerifySignature(BigInteger r, BigInteger s) {
		BigInteger n = ecParams.N;
		// 5.3.1 Draft RFC:  SM2 Public Key Algorithms
		// B1
		if (r.CompareTo(IECConstants.One) < 0 || r.CompareTo(n) >= 0) {
			if (LOG.IsLoggable(Level.FINE)) {
				LOG.Fine("SM2 signature verification failed: r out of range");
			}
			return false;
		}
		// B2
		if (s.CompareTo(IECConstants.One) < 0 || s.CompareTo(n) >= 0) {
			if (LOG.IsLoggable(Level.FINE)) {
				LOG.Fine("SM2 signature verification failed: s out of range");
			}
			return false;
		}
		// B3
		byte[] eHash = DigestDoFinal();
		// B4
		BigInteger e = CalculateE(n, eHash);
		// B5
		BigInteger t = r.Add(s).Mod(n);
		if (t.Equals(IECConstants.Zero)) {
			if (LOG.IsLoggable(Level.FINE)) {
				LOG.Fine("SM2 signature verification failed: t equals zero");
			}
			return false;
		}
		// B6
		ECPoint q = ((ECPublicKeyParameters)ecKey).Q;
		ECPoint x1y1 = ECAlgorithms.SumOfTwoMultiplies(ecParams.G, s, q, t).Normalize();
		if (x1y1.IsInfinity) {
			if (LOG.IsLoggable(Level.FINE)) {
				LOG.Fine("SM2 signature verification failed: calculated point at infinity");
			}
			return false;
		}
		// B7
		BigInteger expectedR = e.Add(x1y1.AffineXCoord.ToBigInteger()).Mod(n);
		return expectedR.Equals(r);
	}

	private void CheckData() {
		switch (state) {
		case SM2Signer.State.INIT:
			break;
		case SM2Signer.State.DATA:
			return;
		default:
			throw new System.InvalidOperationException("SM2Signer needs to be initialized");
		}
		digest.BlockUpdate(z, 0, z.Length);
		this.state = SM2Signer.State.DATA;
	}

	private byte[] DigestDoFinal() {
		byte[] result = new byte[digest.GetDigestSize()];
		digest.DoFinal(result, 0);
		return result;
	}

	/// <summary>
	/// Compute the SM2 <c>Z</c> value -
	/// <c>H(ENTL || ID || a || b || xG || yG || xA || yA)</c> as given in 5.1.4.4 of the draft
	/// RFC "SM2 Public Key Algorithms". This is called once from
	/// <see cref="SM2Signer.Init">init</see> with the digest
	/// freshly reset, and the value returned is prepended to the message before <c>e</c> is
	/// calculated.
	/// </summary>
	/// <param name="userID">the SM2 user ID passed in at init, or the default one if none was given.</param>
	/// <returns>the Z value the message is to be prefixed with.</returns>
	/// <remarks>
	/// An override must leave the digest empty on return - this implementation feeds the digest and
	/// then consumes it with a <c>doFinal()</c>. Returning a zero-length array leaves the
	/// message unprefixed, so a signer constructed with a
	/// <see cref="NullDigest"/> will then sign and verify a caller-supplied
	/// pre-hashed <c>e</c> as passed in, for the case where <c>Z</c> and the message hash
	/// are calculated elsewhere.
	/// </remarks>
	protected virtual byte[] GetZ(byte[] userID) {
		AddUserID(digest, userID);
		AddFieldElement(digest, ecParams.Curve.A);
		AddFieldElement(digest, ecParams.Curve.B);
		AddFieldElement(digest, ecParams.G.AffineXCoord);
		AddFieldElement(digest, ecParams.G.AffineYCoord);
		AddFieldElement(digest, pubPoint.AffineXCoord);
		AddFieldElement(digest, pubPoint.AffineYCoord);
		return DigestDoFinal();
	}

	private void AddUserID(IDigest digest, byte[] userID) {
		int len = userID.Length * 8;
		//        assert len >>> 16 == 0;
		digest.Update((byte)(len >>> 8));
		digest.Update((byte)len);
		digest.BlockUpdate(userID, 0, userID.Length);
	}

	private void AddFieldElement(IDigest digest, ECFieldElement v) {
		byte[] p = v.Encoded;
		digest.BlockUpdate(p, 0, p.Length);
	}

	protected virtual IECMultiplier CreateBasePointMultiplier() {
		return new FixedPointCombMultiplier();
	}

	protected virtual BigInteger CalculateE(BigInteger n, byte[] message) {
		// TODO Should hashes larger than the order be truncated as with ECDSA?
		return new BigInteger(1, message);
	}
}
