namespace Org.BouncyCastle.Crypto.Signers;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using Ed25519 = Org.BouncyCastle.Math.EC.Rfc8032.Ed25519;
using Ed25519PrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.Ed25519PrivateKeyParameters;
using Ed25519PublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.Ed25519PublicKeyParameters;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using ISigner = Org.BouncyCastle.Crypto.ISigner;

public partial class Ed25519ctxSigner : ISigner {
	private readonly Ed25519ctxSigner.Buffer buffer = new Ed25519ctxSigner.Buffer();

	private readonly byte[] context;

	private bool forSigning;

	private Ed25519PrivateKeyParameters privateKey;

	private Ed25519PublicKeyParameters publicKey;

	public Ed25519ctxSigner(byte[] context) {
		if (null == context) {
			throw new System.ArgumentNullException(null, "'context' cannot be null");
		}
		this.context = Arrays.Clone(context);
	}

	public virtual void Init(bool forSigning, ICipherParameters parameters) {
		this.forSigning = forSigning;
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
			throw new System.InvalidOperationException("Ed25519ctxSigner not initialised for signature generation.");
		}
		return buffer.GenerateSignature(privateKey, context);
	}

	public virtual bool VerifySignature(byte[] signature) {
		if (forSigning || null == publicKey) {
			throw new System.InvalidOperationException("Ed25519ctxSigner not initialised for verification");
		}
		return buffer.VerifySignature(publicKey, context, signature);
	}

	public virtual void Reset() {
		buffer.Reset();
	}

	internal sealed partial class Buffer : ByteArrayOutputStream {
		internal byte[] GenerateSignature(Ed25519PrivateKeyParameters privateKey, byte[] ctx) {
			lock (this) {
				byte[] signature = new byte[Ed25519PrivateKeyParameters.SignatureSize];
				privateKey.Sign(Ed25519.Variant.Ed25519ctx, ctx, buf, 0, count, signature, 0);
				Reset();
				return signature;
			}
		}

		internal bool VerifySignature(Ed25519PublicKeyParameters publicKey, byte[] ctx, byte[] signature) {
			lock (this) {
				if (Ed25519.SignatureSize != signature.Length) {
					Reset();
					return false;
				}
				bool result = publicKey.Verify(Ed25519.Variant.Ed25519ctx, ctx, buf, 0, count, signature, 0);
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
