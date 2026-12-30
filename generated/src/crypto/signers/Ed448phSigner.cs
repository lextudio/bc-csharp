namespace Org.BouncyCastle.Crypto.Signers;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using Ed448 = Org.BouncyCastle.Math.EC.Rfc8032.Ed448;
using Ed448PrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.Ed448PrivateKeyParameters;
using Ed448PublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.Ed448PublicKeyParameters;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using ISigner = Org.BouncyCastle.Crypto.ISigner;
using IXof = Org.BouncyCastle.Crypto.IXof;

public partial class Ed448phSigner : ISigner {
	private readonly IXof prehash = Ed448.CreatePrehash();

	private readonly byte[] context;

	private bool forSigning;

	private Ed448PrivateKeyParameters privateKey;

	private Ed448PublicKeyParameters publicKey;

	public Ed448phSigner(byte[] context) {
		if (null == context) {
			throw new System.ArgumentNullException(null, "'context' cannot be null");
		}
		this.context = Arrays.Clone(context);
	}

	public virtual void Init(bool forSigning, ICipherParameters parameters) {
		this.forSigning = forSigning;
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
		prehash.Update(b);
	}

	public virtual void BlockUpdate(byte[] buf, int off, int len) {
		prehash.BlockUpdate(buf, off, len);
	}

	public virtual byte[] GenerateSignature() {
		if (!forSigning || null == privateKey) {
			throw new System.InvalidOperationException("Ed448phSigner not initialised for signature generation.");
		}
		byte[] msg = new byte[Ed448.PrehashSize];
		if (Ed448.PrehashSize != prehash.OutputFinal(msg, 0, Ed448.PrehashSize)) {
			throw new System.InvalidOperationException("Prehash digest failed");
		}
		byte[] signature = new byte[Ed448PrivateKeyParameters.SignatureSize];
		privateKey.Sign(Ed448.Variant.Ed448ph, context, msg, 0, Ed448.PrehashSize, signature, 0);
		return signature;
	}

	public virtual bool VerifySignature(byte[] signature) {
		if (forSigning || null == publicKey) {
			throw new System.InvalidOperationException("Ed448phSigner not initialised for verification");
		}
		if (Ed448.SignatureSize != signature.Length) {
			prehash.Reset();
			return false;
		}
		byte[] msg = new byte[Ed448.PrehashSize];
		if (Ed448.PrehashSize != prehash.OutputFinal(msg, 0, Ed448.PrehashSize)) {
			throw new System.InvalidOperationException("Prehash digest failed");
		}
		return publicKey.Verify(Ed448.Variant.Ed448ph, context, msg, 0, Ed448.PrehashSize, signature, 0);
	}

	public virtual void Reset() {
		prehash.Reset();
	}
}
