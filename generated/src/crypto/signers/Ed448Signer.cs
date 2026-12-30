namespace Org.BouncyCastle.Crypto.Signers;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using Ed448 = Org.BouncyCastle.Math.EC.Rfc8032.Ed448;
using Ed448PrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.Ed448PrivateKeyParameters;
using Ed448PublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.Ed448PublicKeyParameters;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using ISigner = Org.BouncyCastle.Crypto.ISigner;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;

public partial class Ed448Signer : ISigner {
	private readonly Ed448Signer.Buffer buffer = new Ed448Signer.Buffer();

	private readonly byte[] context;

	private bool forSigning;

	private Ed448PrivateKeyParameters privateKey;

	private Ed448PublicKeyParameters publicKey;

	public Ed448Signer(byte[] context) {
		if (null == context) {
			throw new System.ArgumentNullException(null, "'context' cannot be null");
		}
		this.context = Arrays.Clone(context);
	}

	public virtual void Init(bool forSigning, ICipherParameters parameters) {
		this.forSigning = forSigning;
		if (parameters is ParametersWithRandom) {
			parameters = ((ParametersWithRandom)parameters).Parameters;
		}
		if (forSigning) {
			this.privateKey = (Ed448PrivateKeyParameters)parameters;
			this.publicKey = null;
		}
		else {
			this.privateKey = null;
			this.publicKey = (Ed448PublicKeyParameters)parameters;
		}
		CryptoServicesRegistrar.CheckConstraints(Utils.GetDefaultProperties("Ed448", 224, parameters, forSigning));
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
			throw new System.InvalidOperationException("Ed448Signer not initialised for signature generation.");
		}
		return buffer.GenerateSignature(privateKey, context);
	}

	public virtual bool VerifySignature(byte[] signature) {
		if (forSigning || null == publicKey) {
			throw new System.InvalidOperationException("Ed448Signer not initialised for verification");
		}
		return buffer.VerifySignature(publicKey, context, signature);
	}

	public virtual void Reset() {
		buffer.Reset();
	}

	internal sealed partial class Buffer : ByteArrayOutputStream {
		internal byte[] GenerateSignature(Ed448PrivateKeyParameters privateKey, byte[] ctx) {
			lock (this) {
				byte[] signature = new byte[Ed448PrivateKeyParameters.SignatureSize];
				privateKey.Sign(Ed448.Variant.Ed448, ctx, buf, 0, count, signature, 0);
				Reset();
				return signature;
			}
		}

		internal bool VerifySignature(Ed448PublicKeyParameters publicKey, byte[] ctx, byte[] signature) {
			lock (this) {
				if (Ed448.SignatureSize != signature.Length) {
					Reset();
					return false;
				}
				bool result = publicKey.Verify(Ed448.Variant.Ed448, ctx, buf, 0, count, signature, 0);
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
