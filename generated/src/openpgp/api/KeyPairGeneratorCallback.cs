namespace Org.BouncyCastle.Bcpg.OpenPgp.Api;

using Org.BouncyCastle.Sharpen;
using PgpKeyPair = Org.BouncyCastle.Bcpg.OpenPgp.PgpKeyPair;
using PgpKeyPairGenerator = Org.BouncyCastle.Bcpg.OpenPgp.PgpKeyPairGenerator;

/*
 * Callback to generate a {@link PGPKeyPair} from a {@link PGPKeyPairGenerator} instance.
 */
public partial interface IKeyPairGeneratorCallback {
	/*
	 * Generate a {@link PGPKeyPair} by calling a factory method on a given generator instance.
	 *
	 * @param generator PGPKeyPairGenerator
	 * @return generated key pair
	 * @throws PGPException
	 */
	PgpKeyPair GenerateFrom(PgpKeyPairGenerator generator);

	public partial class Util {
		internal sealed class IKeyPairGeneratorCallback_1 : IKeyPairGeneratorCallback {
			internal IKeyPairGeneratorCallback_1() {
			}

			public PgpKeyPair GenerateFrom(PgpKeyPairGenerator generator) {
				return generator.GeneratePrimaryKey();
			}
		}

		public static IKeyPairGeneratorCallback PrimaryKey() {
			return new IKeyPairGeneratorCallback_1();
		}

		internal sealed class IKeyPairGeneratorCallback_2 : IKeyPairGeneratorCallback {
			internal IKeyPairGeneratorCallback_2() {
			}

			public PgpKeyPair GenerateFrom(PgpKeyPairGenerator generator) {
				return generator.GenerateEncryptionSubkey();
			}
		}

		public static IKeyPairGeneratorCallback EncryptionKey() {
			return new IKeyPairGeneratorCallback_2();
		}

		internal sealed class IKeyPairGeneratorCallback_3 : IKeyPairGeneratorCallback {
			internal IKeyPairGeneratorCallback_3() {
			}

			public PgpKeyPair GenerateFrom(PgpKeyPairGenerator generator) {
				return generator.GenerateSigningSubkey();
			}
		}

		public static IKeyPairGeneratorCallback SigningKey() {
			return new IKeyPairGeneratorCallback_3();
		}
	}
}

public sealed class IKeyPairGeneratorCallbackLambda(System.Func<PgpKeyPairGenerator, PgpKeyPair> body) : IKeyPairGeneratorCallback {
	public PgpKeyPair GenerateFrom(PgpKeyPairGenerator a0) {
		return body(a0);
	}
}
