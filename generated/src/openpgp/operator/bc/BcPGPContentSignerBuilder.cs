namespace Org.BouncyCastle.Bcpg.OpenPgp.Bc;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using CryptoException = Org.BouncyCastle.Crypto.CryptoException;
using IPgpContentSigner = Org.BouncyCastle.Bcpg.OpenPgp.IPgpContentSigner;
using IPgpContentSignerBuilder = Org.BouncyCastle.Bcpg.OpenPgp.IPgpContentSignerBuilder;
using IPgpDigestCalculator = Org.BouncyCastle.Bcpg.OpenPgp.IPgpDigestCalculator;
using ISigner = Org.BouncyCastle.Crypto.ISigner;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using PgpPrivateKey = Org.BouncyCastle.Bcpg.OpenPgp.PgpPrivateKey;
using PgpRuntimeOperationException = Org.BouncyCastle.Bcpg.OpenPgp.PgpRuntimeOperationException;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using TeeOutputStream = Org.BouncyCastle.Utilities.IO.TeeOutputStream;

public partial class BcPgpContentSignerBuilder : IPgpContentSignerBuilder {
	private BcPgpDigestCalculatorProvider digestCalculatorProvider = new BcPgpDigestCalculatorProvider();

	private BcPgpKeyConverter keyConverter = new BcPgpKeyConverter();

	private int hashAlgorithm;

	private SecureRandom random;

	private int keyAlgorithm;

	public BcPgpContentSignerBuilder(int keyAlgorithm, int hashAlgorithm) {
		this.keyAlgorithm = keyAlgorithm;
		this.hashAlgorithm = hashAlgorithm;
	}

	public virtual BcPgpContentSignerBuilder SetSecureRandom(SecureRandom random) {
		this.random = random;
		return this;
	}

	internal sealed class IPgpContentSigner_1 : IPgpContentSigner {
		internal IPgpContentSigner_1(BcPgpContentSignerBuilder outer_, int val_signatureType, PgpPrivateKey val_privateKey, ISigner val_signer, IPgpDigestCalculator val_digestCalculator) {
			this.outer_ = outer_;
			this.val_signatureType = val_signatureType;
			this.val_privateKey = val_privateKey;
			this.val_signer = val_signer;
			this.val_digestCalculator = val_digestCalculator;
		}

		public int GetType() {
			return val_signatureType;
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
				return val_privateKey.KeyId;
			}
		}

		public OutputStream OutputStream {
			get {
				return new TeeOutputStream(new SignerOutputStream(val_signer), val_digestCalculator.OutputStream);
			}
		}

		public byte[] Signature {
			get {
				try {
					return val_signer.GenerateSignature();
				}
				catch (CryptoException e) {
					throw new PgpRuntimeOperationException("Unable to create signature: " + e.Message, e);
				}
			}
		}

		public byte[] Digest {
			get {
				return val_digestCalculator.Digest;
			}
		}

		internal readonly int val_signatureType;

		internal readonly PgpPrivateKey val_privateKey;

		internal readonly ISigner val_signer;

		internal readonly IPgpDigestCalculator val_digestCalculator;

		internal readonly BcPgpContentSignerBuilder outer_;
	}

	public virtual IPgpContentSigner Build(int signatureType, PgpPrivateKey privateKey) {
		AsymmetricKeyParameter privKeyParam = keyConverter.GetPrivateKey(privateKey);
		IPgpDigestCalculator digestCalculator = digestCalculatorProvider.Get(hashAlgorithm);
		ISigner signer = BcImplProvider.CreateSigner(keyAlgorithm, hashAlgorithm, privKeyParam);
		if (random != null) {
			signer.Init(true, new ParametersWithRandom(privKeyParam, random));
		}
		else {
			signer.Init(true, privKeyParam);
		}
		return new IPgpContentSigner_1(this, signatureType, privateKey, signer, digestCalculator);
	}
}
