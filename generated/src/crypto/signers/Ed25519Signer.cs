namespace Org.BouncyCastle.Crypto.Signers;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using Ed25519 = Org.BouncyCastle.Math.EC.Rfc8032.Ed25519;
using Ed25519PrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.Ed25519PrivateKeyParameters;
using Ed25519PublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.Ed25519PublicKeyParameters;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using ISigner = Org.BouncyCastle.Crypto.ISigner;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;

public partial class Ed25519Signer : ISigner {
	private readonly Ed25519Signer.Buffer buffer = new Ed25519Signer.Buffer();

	private bool forSigning;

	private Ed25519PrivateKeyParameters privateKey;

	private Ed25519PublicKeyParameters publicKey;

	public Ed25519Signer() {
	}

	public virtual void Init(bool forSigning, ICipherParameters parameters) {
		this.forSigning = forSigning;
		if (parameters is ParametersWithRandom) {
			parameters = ((ParametersWithRandom)parameters).Parameters;
		}
		if (forSigning) {
			this.privateKey = (Ed25519PrivateKeyParameters)parameters;
			this.publicKey = null;
		}
		else {
			this.privateKey = null;
			this.publicKey = (Ed25519PublicKeyParameters)parameters;
		}
		CryptoServicesRegistrar.CheckConstraints(Utils.GetDefaultProperties("Ed25519", 128, parameters, forSigning));
		Reset();
	}

	public virtual void Update(byte b) {
		buffer.Write((sbyte)b);
	}

	public virtual void BlockUpdate(byte[] buf, int off, int len) {
		buffer.Write(buf, off, len);
	}

	public virtual byte[] GenerateSignature() {
		if (!forSigning || null == privateKey) {
			throw new System.InvalidOperationException("Ed25519Signer not initialised for signature generation.");
		}
		return buffer.GenerateSignature(privateKey);
	}

	public virtual bool VerifySignature(byte[] signature) {
		if (forSigning || null == publicKey) {
			throw new System.InvalidOperationException("Ed25519Signer not initialised for verification");
		}
		return buffer.VerifySignature(publicKey, signature);
	}

	public virtual void Reset() {
		buffer.Reset();
	}

	internal sealed partial class Buffer : ByteArrayOutputStream {
		internal byte[] GenerateSignature(Ed25519PrivateKeyParameters privateKey) {
			lock (this) {
				byte[] signature = new byte[Ed25519PrivateKeyParameters.SignatureSize];
				privateKey.Sign(Ed25519.Variant.Ed25519, null, buf, 0, count, signature, 0);
				Reset();
				return signature;
			}
		}

		internal bool VerifySignature(Ed25519PublicKeyParameters publicKey, byte[] signature) {
			lock (this) {
				if (Ed25519.SignatureSize != signature.Length) {
					Reset();
					return false;
				}
				bool result = publicKey.Verify(Ed25519.Variant.Ed25519, null, buf, 0, count, signature, 0);
				Reset();
				return result;
			}
		}

		public override void Reset() {
			lock (this) {
				Arrays.Fill(buf, 0, count, unchecked((byte)(0)));
				this.count = 0;
			}
		}
	}
}
