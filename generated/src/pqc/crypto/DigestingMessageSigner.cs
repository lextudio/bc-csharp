namespace Org.BouncyCastle.Pqc.Crypto;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using ISigner = Org.BouncyCastle.Crypto.ISigner;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;

/// <summary>
/// Implements the sign and verify functions for a Signature Scheme using a hash function to allow processing of large messages.
/// </summary>
public partial class DigestingMessageSigner : ISigner {
	private readonly IDigest messDigest;

	private readonly IMessageSigner messSigner;

	private bool forSigning;

	public DigestingMessageSigner(IMessageSigner messSigner, IDigest messDigest) {
		this.messSigner = messSigner;
		this.messDigest = messDigest;
	}

	public virtual void Init(bool forSigning, ICipherParameters param) {
		this.forSigning = forSigning;
		AsymmetricKeyParameter k;
		if (param is ParametersWithRandom) {
			k = (AsymmetricKeyParameter)((ParametersWithRandom)param).Parameters;
		}
		else {
			k = (AsymmetricKeyParameter)param;
		}
		if (forSigning && !k.IsPrivate) {
			throw new System.ArgumentException("Signing Requires Private Key.");
		}
		if (!forSigning && k.IsPrivate) {
			throw new System.ArgumentException("Verification Requires Public Key.");
		}
		Reset();
		messSigner.Init(forSigning, param);
	}

	/// <summary>
	/// This function signs the message that has been updated, making use of the
	/// private key.
	/// </summary>
	/// <returns>the signature of the message.</returns>
	public virtual byte[] GenerateSignature() {
		if (!forSigning) {
			throw new System.InvalidOperationException("DigestingMessageSigner not initialised for signature generation.");
		}
		byte[] hash = new byte[messDigest.GetDigestSize()];
		messDigest.DoFinal(hash, 0);
		return messSigner.GenerateSignature(hash);
	}

	public virtual void Update(byte b) {
		messDigest.Update(b);
	}

	public virtual void BlockUpdate(byte[] @in, int off, int len) {
		messDigest.BlockUpdate(@in, off, len);
	}

	public virtual void Reset() {
		messDigest.Reset();
	}

	/// <summary>
	/// This function verifies the signature of the message that has been
	/// updated, with the aid of the public key.
	/// </summary>
	/// <param name="signature">the signature of the message is given as a byte array.</param>
	/// <returns>true if the signature has been verified, false otherwise.</returns>
	public virtual bool VerifySignature(byte[] signature) {
		if (forSigning) {
			throw new System.InvalidOperationException("DigestingMessageSigner not initialised for verification");
		}
		byte[] hash = new byte[messDigest.GetDigestSize()];
		messDigest.DoFinal(hash, 0);
		return messSigner.VerifySignature(hash, signature);
	}
}
