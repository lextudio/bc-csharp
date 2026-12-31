namespace Org.BouncyCastle.Bcpg.OpenPgp.Api;

using Org.BouncyCastle.Sharpen;
using PgpException = Org.BouncyCastle.Bcpg.OpenPgp.PgpException;
using PgpKeyPair = Org.BouncyCastle.Bcpg.OpenPgp.PgpKeyPair;
using PgpKeyPairGenerator = Org.BouncyCastle.Bcpg.OpenPgp.PgpKeyPairGenerator;

/// <summary>
/// Callback to generate a <see cref="PgpKeyPair"/> from a <see cref="PgpKeyPairGenerator"/> instance.
/// </summary>
public partial interface IKeyPairGeneratorCallback {
	/// <summary>
	/// Generate a <see cref="PgpKeyPair"/> by calling a factory method on a given generator instance.
	/// </summary>
	/// <param name="generator">PGPKeyPairGenerator</param>
	/// <returns>generated key pair</returns>
	/// <exception cref="PgpException"></exception>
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
