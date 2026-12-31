namespace Org.BouncyCastle.Pqc.Crypto.Snova;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using Gf16 = Org.BouncyCastle.Math.Raw.Gf16;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;

/// <summary>
/// Implementation of the SNOVA asymmetric key pair generator, following the round 3 specification
/// (SNOVA v3.0).
/// </summary>
/// <remarks>
/// <para>
/// A key pair comes from one 48-byte draw: a 16-byte public seed and a 32-byte private seed. The
/// public key is the public seed followed by the packed P22 of the m1 public matrices; the private
/// key is the two seeds followed by the first 48 bytes of SHAKE256 of the public key.
/// </para>
///
/// <para>References:</para>
/// <list type="bullet">
///   <item><description><see href="https://snova.pqclab.org/">SNOVA Official Website</see></description></item>
///   <item><description><see href="https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/SNOVA_specifications.pdf">SNOVA Specification, version 3.0</see></description></item>
///   <item><description><see href="https://github.com/PQCLAB-SNOVA/SNOVA">SNOVA Reference Implementation</see></description></item>
/// </list>
/// </remarks>
public partial class SnovaKeyPairGenerator : IAsymmetricCipherKeyPairGenerator {
	private const int seedLength = 48;

	internal const int publicSeedLength = 16;

	internal const int privateSeedLength = 32;

	internal const int publicKeyHashLength = 48;

	private SnovaParameters @params;

	private SecureRandom random;

	private bool initialized;

	public virtual void Init(KeyGenerationParameters param) {
		SnovaKeyGenerationParameters snovaParams = (SnovaKeyGenerationParameters)param;
		this.@params = snovaParams.GetParameters();
		this.random = snovaParams.Random;
		this.initialized = true;
	}

	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		if (!initialized) {
			throw new System.InvalidOperationException("SNOVA key pair generator not initialized");
		}
		// the public seed, then the private seed
		byte[] seedPair = new byte[seedLength];
		byte[] sk = new byte[@params.PrivateKeyLength];
		try {
			random.NextBytes(seedPair);
			byte[] pk = DerivePublicKey(@params, seedPair);
			JavaSystem.Arraycopy(seedPair, 0, sk, 0, seedLength);
			HashPublicKey(pk, sk, seedLength);
			SnovaPublicKeyParameters pubKey = new SnovaPublicKeyParameters(@params, pk);
			// the private key parameters keep a copy of their own, and have no need to check a public
			// key the private key was just formed from
			SnovaPrivateKeyParameters privKey = new SnovaPrivateKeyParameters(@params, sk, pubKey, false);
			return new AsymmetricCipherKeyPair(pubKey, privKey);
		}
		finally {
			Arrays.Fill(seedPair, unchecked((byte)(0)));
			Arrays.Fill(sk, unchecked((byte)(0)));
		}
	}

	/// <summary>
	/// The hash of a public key that a private key holds and the signed hash absorbs: the first
	/// publicKeyHashLength bytes of SHAKE256 of the public key, written to out at outOff.
	/// </summary>
	internal static void HashPublicKey(byte[] pk, byte[] @out, int outOff) {
		ShakeDigest shake = new ShakeDigest(256);
		shake.BlockUpdate(pk, 0, pk.Length);
		shake.OutputFinal(@out, outOff, publicKeyHashLength);
	}

	/// <summary>
	/// The public key of a seed pair, the public seed at seeds[0] followed by the private seed: the
	/// public seed, then the packed P22 of the m1 public matrices.
	/// </summary>
	internal static byte[] DerivePublicKey(SnovaParameters @params, byte[] seeds) {
		SnovaEngine engine = SnovaEngine.GetInstance(@params);
		int lsq = @params.Lsq;
		byte[] t12 = new byte[@params.V * @params.O * lsq];
		byte[] f12 = new byte[@params.M1 * @params.V * @params.O * lsq];
		byte[] p22 = new byte[@params.M1 * @params.O * @params.O * lsq];
		try {
			engine.GenT12(seeds, publicSeedLength, t12);
			byte[] p = engine.GenPublicMatrices(seeds, 0);
			engine.GenF12AndP22(p, t12, f12, p22);
			byte[] pk = new byte[@params.PublicKeyLength];
			JavaSystem.Arraycopy(seeds, 0, pk, 0, publicSeedLength);
			Gf16.Encode(p22, pk, publicSeedLength, p22.Length);
			return pk;
		}
		finally {
			Arrays.Fill(t12, unchecked((byte)(0)));
			Arrays.Fill(f12, unchecked((byte)(0)));
		}
	}
}
