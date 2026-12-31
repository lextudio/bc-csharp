namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>SQIsign key-pair generator.</summary>
/// <remarks>
/// <para>
/// Each key pair takes 48 bytes from the random source; every random choice of the key generation is derived from
/// them, as in the reference implementation, so the NIST KAT generator's random source reproduces its key pairs.
/// </para>
/// <para>
/// <see cref="SQIsignKeyPairGenerator.GenerateKeyPair"/> throws an <c>IllegalStateException</c>, with negligible probability, when the
/// ideal-to-isogeny translation finds no solution, where the reference implementation aborts, or when the search for a
/// point of the torsion basis of the public key's curve gives up. Its other failures it retries from the same 48 bytes,
/// as the reference implementation does.
/// </para>
/// <para>
/// Key generation is constant time only in part, as in the reference implementation; see the package documentation.
/// </para>
/// </remarks>
public partial class SQIsignKeyPairGenerator : IAsymmetricCipherKeyPairGenerator {
	private SQIsignParameters @params;

	private SecureRandom random;

	private bool initialized;

	public virtual void Init(KeyGenerationParameters param) {
		SQIsignKeyGenerationParameters p = (SQIsignKeyGenerationParameters)param;
		this.@params = p.GetParameters();
		this.random = p.Random;
		this.initialized = true;
	}

	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		if (!initialized) {
			throw new System.InvalidOperationException("SQIsign key pair generator not initialized");
		}
		SQIsignEngine engine = @params.GetEngine();
		SQIsignPublicKeyData pk = new SQIsignPublicKeyData(engine.gf);
		SQIsignSecretKeyData sk = new SQIsignSecretKeyData(engine.gf);
		byte[] seed = new byte[SQIsignPrng.SEED_BYTES];
		random.NextBytes(seed);
		try {
			engine.keyGen.Keygen(pk, sk, seed);
		}
		finally {
			Arrays.Fill(seed, unchecked((byte)(0)));
		}
		byte[] pkEnc = new byte[engine.publicKeyBytes];
		byte[] skEnc = new byte[engine.secretKeyBytes];
		try {
			engine.encode.PublicKeyToBytes(pkEnc, 0, pk);
			engine.encode.SecretKeyToBytes(skEnc, 0, sk, pk);
			return new AsymmetricCipherKeyPair(new SQIsignPublicKeyParameters(@params, pkEnc), new SQIsignPrivateKeyParameters(@params, skEnc));
		}
		finally {
			Arrays.Fill(skEnc, unchecked((byte)(0)));
		}
	}
}
