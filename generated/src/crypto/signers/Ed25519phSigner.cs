namespace Org.BouncyCastle.Crypto.Signers;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using Ed25519 = Org.BouncyCastle.Math.EC.Rfc8032.Ed25519;
using Ed25519PrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.Ed25519PrivateKeyParameters;
using Ed25519PublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.Ed25519PublicKeyParameters;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using ISigner = Org.BouncyCastle.Crypto.ISigner;

public partial class Ed25519phSigner : ISigner {
	private readonly IDigest prehash = Ed25519.CreatePrehash();

	private readonly byte[] context;

	private bool forSigning;

	private Ed25519PrivateKeyParameters privateKey;

	private Ed25519PublicKeyParameters publicKey;

	public Ed25519phSigner(byte[] context) {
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
		prehash.Update(b);
	}

	public virtual void BlockUpdate(byte[] buf, int off, int len) {
		prehash.BlockUpdate(buf, off, len);
	}

	public virtual byte[] GenerateSignature() {
		if (!forSigning || null == privateKey) {
			throw new System.InvalidOperationException("Ed25519phSigner not initialised for signature generation.");
		}
		byte[] msg = new byte[Ed25519.PrehashSize];
		if (Ed25519.PrehashSize != prehash.DoFinal(msg, 0)) {
			throw new System.InvalidOperationException("Prehash digest failed");
		}
		byte[] signature = new byte[Ed25519PrivateKeyParameters.SignatureSize];
		privateKey.Sign(Ed25519.Variant.Ed25519ph, context, msg, 0, Ed25519.PrehashSize, signature, 0);
		return signature;
	}

	public virtual bool VerifySignature(byte[] signature) {
		if (forSigning || null == publicKey) {
			throw new System.InvalidOperationException("Ed25519phSigner not initialised for verification");
		}
		if (Ed25519.SignatureSize != signature.Length) {
			prehash.Reset();
			return false;
		}
		byte[] msg = new byte[Ed25519.PrehashSize];
		if (Ed25519.PrehashSize != prehash.DoFinal(msg, 0)) {
			throw new System.InvalidOperationException("Prehash digest failed");
		}
		return publicKey.Verify(Ed25519.Variant.Ed25519ph, context, msg, 0, Ed25519.PrehashSize, signature, 0);
	}

	public virtual void Reset() {
		prehash.Reset();
	}
}
