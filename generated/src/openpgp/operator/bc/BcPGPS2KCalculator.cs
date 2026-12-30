namespace Org.BouncyCastle.Bcpg.OpenPgp.Bc;

using Org.BouncyCastle.Sharpen;
using Argon2BytesGenerator = Org.BouncyCastle.Crypto.Generators.Argon2BytesGenerator;
using Argon2Parameters = Org.BouncyCastle.Crypto.Parameters.Argon2Parameters;
using IPgps2kCalculator = Org.BouncyCastle.Bcpg.OpenPgp.IPgps2kCalculator;
using PgpException = Org.BouncyCastle.Bcpg.OpenPgp.PgpException;
using S2k = Org.BouncyCastle.Bcpg.S2k;

/*
 * A {@link PGPS2KCalculator} backed by the lightweight {@link Argon2BytesGenerator}. The cost parameters
 * are bounded by the caller ({@code PGPUtil.makeKeyFromPassPhrase}) before this is invoked.
 */
public partial class BcPgps2kCalculator : IPgps2kCalculator {
	public virtual int GetType() {
		return S2k.Argon2;
	}

	public virtual byte[] MakeKey(char[] passPhrase, S2k s2k, int keyLen) {
		if (s2k.Type != S2k.Argon2) {
			throw new PgpException("s2k function not Argon2");
		}
		byte[] keyBytes = new byte[keyLen];
		Argon2Parameters.Builder builder = (new Argon2Parameters.Builder(Argon2Parameters.Argon2id)).WithSalt(s2k.GetIV()).WithIterations(s2k.GetPasses()).WithParallelism(s2k.GetParallelism()).WithMemoryPowOfTwo(s2k.GetMemorySizeExponent()).WithVersion(Argon2Parameters.Version13);
		Argon2BytesGenerator argon2 = new Argon2BytesGenerator();
		argon2.Init(builder.Build());
		argon2.GenerateBytes(passPhrase, keyBytes);
		return keyBytes;
	}
}
