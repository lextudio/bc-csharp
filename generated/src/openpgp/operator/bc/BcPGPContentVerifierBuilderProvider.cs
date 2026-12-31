namespace Org.BouncyCastle.Bcpg.OpenPgp.Bc;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using IPgpContentVerifier = Org.BouncyCastle.Bcpg.OpenPgp.IPgpContentVerifier;
using IPgpContentVerifierBuilder = Org.BouncyCastle.Bcpg.OpenPgp.IPgpContentVerifierBuilder;
using IPgpContentVerifierBuilderProvider = Org.BouncyCastle.Bcpg.OpenPgp.IPgpContentVerifierBuilderProvider;
using ISigner = Org.BouncyCastle.Crypto.ISigner;
using PgpPublicKey = Org.BouncyCastle.Bcpg.OpenPgp.PgpPublicKey;

public partial class BcPgpContentVerifierBuilderProvider : IPgpContentVerifierBuilderProvider {
	private BcPgpKeyConverter keyConverter = new BcPgpKeyConverter();

	public BcPgpContentVerifierBuilderProvider() {
	}

	public virtual IPgpContentVerifierBuilder Get(int keyAlgorithm, int hashAlgorithm) {
		return new BcPgpContentVerifierBuilderProvider.BcPgpContentVerifierBuilder(this, keyAlgorithm, hashAlgorithm);
	}

	internal partial class BcPgpContentVerifierBuilder : IPgpContentVerifierBuilder {
		internal int hashAlgorithm;

		internal int keyAlgorithm;

		public BcPgpContentVerifierBuilder(BcPgpContentVerifierBuilderProvider outer_, int keyAlgorithm, int hashAlgorithm) {
			this.outer_ = outer_;
			this.keyAlgorithm = keyAlgorithm;
			this.hashAlgorithm = hashAlgorithm;
		}

		internal sealed class IPgpContentVerifier_1 : IPgpContentVerifier {
			internal IPgpContentVerifier_1(BcPgpContentVerifierBuilderProvider.BcPgpContentVerifierBuilder outer_, PgpPublicKey val_publicKey, ISigner val_signer) {
				this.outer_ = outer_;
				this.val_publicKey = val_publicKey;
				this.val_signer = val_signer;
			}

			public int HashAlgorithm {
				get {
					return outer_.hashAlgorithm;
				}
			}

			public int KeyAlgorithm {
				get {
					return outer_.keyAlgorithm;
				}
			}

			public long KeyID {
				get {
					return val_publicKey.KeyId;
				}
			}

			public bool Verify(byte[] expected) {
				return val_signer.VerifySignature(expected);
			}

			public OutputStream OutputStream {
				get {
					return new SignerOutputStream(val_signer);
				}
			}

			internal readonly PgpPublicKey val_publicKey;

			internal readonly ISigner val_signer;

			internal readonly BcPgpContentVerifierBuilderProvider.BcPgpContentVerifierBuilder outer_;
		}

		public virtual IPgpContentVerifier Build(PgpPublicKey publicKey) {
			AsymmetricKeyParameter pubParam = outer_.keyConverter.GetPublicKey(publicKey);
			ISigner signer = BcImplProvider.CreateSigner(keyAlgorithm, hashAlgorithm, pubParam);
			signer.Init(false, pubParam);
			return new IPgpContentVerifier_1(this, publicKey, signer);
		}

		internal readonly BcPgpContentVerifierBuilderProvider outer_;
	}
}
