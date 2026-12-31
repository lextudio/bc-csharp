namespace Org.BouncyCastle.Crypto.Kems;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using ConstraintUtils = Org.BouncyCastle.Crypto.Constraints.ConstraintUtils;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using ECAlgorithms = Org.BouncyCastle.Math.EC.ECAlgorithms;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECDomainParameters = Org.BouncyCastle.Crypto.Parameters.ECDomainParameters;
using IECMultiplier = Org.BouncyCastle.Math.EC.Multiplier.IECMultiplier;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using ECPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPublicKeyParameters;
using FixedPointCombMultiplier = Org.BouncyCastle.Math.EC.Multiplier.FixedPointCombMultiplier;
using IDerivationFunction = Org.BouncyCastle.Crypto.IDerivationFunction;
using IEncapsulatedSecretGenerator = Org.BouncyCastle.Crypto.IEncapsulatedSecretGenerator;
using ISecretWithEncapsulation = Org.BouncyCastle.Crypto.ISecretWithEncapsulation;
using KdfParameters = Org.BouncyCastle.Crypto.Parameters.KdfParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>The ECIES Key Encapsulation Mechanism (ECIES-KEM) from ISO 18033-2.</summary>
public partial class EcieskemGenerator : IEncapsulatedSecretGenerator {
	private static readonly BigInteger ONE = BigInteger.ValueOf(1);

	private IDerivationFunction kdf;

	private SecureRandom rnd;

	private readonly int keySize;

	private bool CofactorMode;

	private bool OldCofactorMode;

	private bool SingleHashMode;

	/// <summary>Set up the ECIES-KEM.</summary>
	/// <param name="keySize">size of the key to be generated (in bytes).</param>
	/// <param name="kdf">the key derivation function to be used.</param>
	/// <param name="rnd">the random source for the session key.</param>
	public EcieskemGenerator(int keySize, IDerivationFunction kdf, SecureRandom rnd) {
		this.keySize = keySize;
		this.kdf = kdf;
		this.rnd = rnd;
		this.CofactorMode = false;
		this.OldCofactorMode = false;
		this.SingleHashMode = false;
	}

	/// <summary>Set up the ECIES-KEM.</summary>
	/// <param name="keyLen">length in bytes of key to generate</param>
	/// <param name="kdf">the key derivation function to be used.</param>
	/// <param name="rnd">the random source for the session key.</param>
	/// <param name="cofactorMode">if true use the new cofactor ECDH.</param>
	/// <param name="oldCofactorMode">if true use the old cofactor ECDH.</param>
	/// <param name="singleHashMode">if true use single hash mode.</param>
	public EcieskemGenerator(int keyLen, IDerivationFunction kdf, SecureRandom rnd, bool cofactorMode, bool oldCofactorMode, bool singleHashMode) {
		this.kdf = kdf;
		this.rnd = rnd;
		this.keySize = keyLen;
		// If both cofactorMode and oldCofactorMode are set to true
		// then the implementation will use the new cofactor ECDH
		this.CofactorMode = cofactorMode;
		// https://www.shoup.net/iso/std4.pdf, Page 34.
		if (cofactorMode) {
			this.OldCofactorMode = false;
		}
		else {
			this.OldCofactorMode = oldCofactorMode;
		}
		this.SingleHashMode = singleHashMode;
	}

	private IECMultiplier CreateBasePointMultiplier() {
		return new FixedPointCombMultiplier();
	}

	public virtual ISecretWithEncapsulation GenerateEncapsulated(AsymmetricKeyParameter recipientKey) {
		if (!(recipientKey is ECPublicKeyParameters)) {
			throw new System.ArgumentException("EC public key required");
		}
		ECPublicKeyParameters ecPubKey = (ECPublicKeyParameters)recipientKey;
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties("ECIESKem", ConstraintUtils.BitsOfSecurityFor(ecPubKey.Parameters.Curve), recipientKey, CryptoServicePurpose.Encryption));
		ECDomainParameters ecParams = ecPubKey.Parameters;
		ECCurve curve = ecParams.Curve;
		BigInteger n = ecParams.N;
		BigInteger h = ecParams.H;
		// Generate the ephemeral key pair
		BigInteger r = BigIntegers.CreateRandomInRange(ONE, n, rnd);
		// Compute the static-ephemeral key agreement
		BigInteger rPrime = OldCofactorMode ? r.Multiply(h).Mod(n) : r;
		IECMultiplier basePointMultiplier = CreateBasePointMultiplier();
		ECPoint[] ghTilde = new ECPoint[] { basePointMultiplier.Multiply(ecParams.G, r), ECAlgorithms.MultiplySecret(ecPubKey.Q, rPrime, n) };
		// NOTE: More efficient than normalizing each individually
		curve.NormalizeAll(ghTilde);
		ECPoint gTilde = ghTilde[0];
		ECPoint hTilde = ghTilde[1];
		// Encode the ephemeral public key
		byte[] C = gTilde.GetEncoded(false);
		byte[] enc = new byte[C.Length];
		JavaSystem.Arraycopy(C, 0, enc, 0, C.Length);
		// Encode the shared secret value
		byte[] PEH = hTilde.AffineXCoord.Encoded;
		return new SecretWithEncapsulationImpl(DeriveKey(SingleHashMode, kdf, this.keySize, C, PEH), enc);
	}

	internal static byte[] DeriveKey(bool SingleHashMode, IDerivationFunction kdf, int keyLen, byte[] C, byte[] PEH) {
		byte[] kdfInput = PEH;
		if (!SingleHashMode) {
			kdfInput = Arrays.Concatenate(C, PEH);
			Arrays.Fill(PEH, unchecked((byte)(0)));
		}
		try {
			// Initialise the KDF
			kdf.Init(new KdfParameters(kdfInput, null));
			// Generate the secret key
			byte[] K = new byte[keyLen];
			kdf.GenerateBytes(K, 0, K.Length);
			// Return the ciphertext
			return K;
		}
		finally {
			Arrays.Fill(kdfInput, unchecked((byte)(0)));
		}
	}
}
