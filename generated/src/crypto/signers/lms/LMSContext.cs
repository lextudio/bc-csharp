namespace Org.BouncyCastle.Pqc.Crypto.Lms;

using Org.BouncyCastle.Sharpen;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;

/// <summary>
/// The digest an LMS or HSS message is absorbed into before it is signed or verified, carrying the
/// one-time key or signature the operation will use. Obtain one from
/// <see cref="ILmsContextBasedSigner.GenerateLmsContext"/> or
/// <see cref="ILmsContextBasedVerifier.GenerateLmsContext"/>,
/// feed it the message through the <see cref="IDigest"/> methods, then hand it back to the key. Its
/// contents are read by <see cref="LmsEngine"/> only.
/// </summary>
public partial class LmsContext : IDigest {
	private readonly byte[] C_;

	private readonly LMOtsPrivateKey key;

	private readonly LMSigParameters sigParams;

	private readonly byte[][] path;

	private readonly LMOtsPublicKey publicKey;

	private readonly object signature;

	private LmsSignedPubKey[] signedPubKeys;

	private volatile IDigest digest;

	internal LmsContext(LMOtsPrivateKey key, LMSigParameters sigParams, IDigest digest, byte[] C, byte[][] path) {
		this.key = key;
		this.sigParams = sigParams;
		this.digest = digest;
		this.C_ = C;
		this.path = path;
		this.publicKey = null;
		this.signature = null;
	}

	internal LmsContext(LMOtsPublicKey publicKey, object signature, IDigest digest) {
		this.publicKey = publicKey;
		this.signature = signature;
		this.digest = digest;
		this.C_ = null;
		this.key = null;
		this.sigParams = null;
		this.path = null;
	}

	public virtual byte[] C {
		get {
			return C_;
		}
	}

	/// <summary>Write Q, the message hash, to the given buffer. The context cannot be used afterwards.</summary>
	/// <param name="output">the byte array Q is to be copied into.</param>
	/// <param name="outOff">the offset into the byte array Q is to start at.</param>
	/// <returns>the number of bytes written.</returns>
	/// <remarks>
	/// A caller that goes on to append the LM-OTS checksum needs two bytes beyond the value written here.
	/// </remarks>
	public virtual int OutputQ(byte[] output, int outOff) {
		IDigest digest = Digest;
		int qLen = digest.GetDigestSize();
		if (outOff > output.Length - qLen) {
			throw new OutputLengthException("output buffer too short");
		}
		digest.DoFinal(output, outOff);
		this.digest = null;
		return qLen;
	}

	/// <summary>
	/// Take Q, the message hash, in the buffer shape the LM-OTS chaining expects: the N bytes of Q,
	/// followed by room for the two bytes of <c>LM_OTS.cksm(byte[], int, LMOtsParameters)</c> that the
	/// caller appends (RFC 8554 sec. 4.5). The context cannot be used afterwards.
	/// </summary>
	internal virtual byte[] CollectQ(LMOtsParameters otsParameters) {
		byte[] Q = new byte[otsParameters.N + 2];
		OutputQ(Q, 0);
		return Q;
	}

	/// <summary>
	/// Kc, the LM-OTS public key the signature this context carries computes for itself over the
	/// message absorbed into it. The context cannot be used afterwards.
	/// </summary>
	internal virtual byte[] CalculateKc() {
		// Either an LMS signature, whose LM-OTS part this verifies, or a bare LM-OTS one
		LMOtsSignature otsSignature = (signature is LmsSignature) ? ((LmsSignature)signature).OtsSignature : (LMOtsSignature)signature;
		return LMOts.CalculateKc(publicKey, otsSignature, CollectQ(publicKey.Parameter));
	}

	/// <summary>
	/// Complete the LMS signature of the one-time key this context was opened on, over the message
	/// absorbed into it (RFC 8554 sec. 5.4.1). The context cannot be used afterwards.
	/// </summary>
	internal virtual LmsSignature GenerateSignature() {
		byte[] Q = CollectQ(key.GetParameter());
		LMOtsSignature otsSignature = LMOts.LMOtsGenerateSignature(key, Q, C_);
		return new LmsSignature(key.Q, otsSignature, sigParams, path);
	}

	internal virtual byte[][] GetPath() {
		return path;
	}

	internal virtual LMOtsPrivateKey GetPrivateKey() {
		return key;
	}

	public virtual LMOtsPublicKey PublicKey {
		get {
			return publicKey;
		}
	}

	internal virtual LMSigParameters GetSigParams() {
		return sigParams;
	}

	public virtual object Signature {
		get {
			return signature;
		}
	}

	internal virtual LmsSignedPubKey[] GetSignedPubKeys() {
		return signedPubKeys;
	}

	internal virtual LmsContext WithSignedPublicKeys(LmsSignedPubKey[] signedPubKeys) {
		this.signedPubKeys = signedPubKeys;
		return this;
	}

	public virtual string AlgorithmName {
		get {
			return digest.AlgorithmName;
		}
	}

	public virtual int GetDigestSize() {
		return digest.GetDigestSize();
	}

	public virtual void Update(byte @in) {
		Digest.Update(@in);
	}

	public virtual void BlockUpdate(byte[] @in, int inOff, int len) {
		Digest.BlockUpdate(@in, inOff, len);
	}

	public virtual int DoFinal(byte[] @out, int outOff) {
		throw new System.NotSupportedException("LmsContext is finished by OutputQ");
	}

	public virtual void Reset() {
		throw new System.NotSupportedException("LmsContext cannot be reset");
	}
}
