namespace Org.BouncyCastle.Crypto.Macs;

using Org.BouncyCastle.Sharpen;
using Blake3Digest = Org.BouncyCastle.Crypto.Digests.Blake3Digest;
using Blake3Parameters = Org.BouncyCastle.Crypto.Parameters.Blake3Parameters;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IMac = Org.BouncyCastle.Crypto.IMac;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;

/// <summary>Bouncy implementation of Blake3Mac.</summary>
public partial class Blake3Mac : IMac {
	/// <summary>Digest.</summary>
	private readonly Blake3Digest theDigest;

	/// <summary>Create a blake3Mac with the specified digest.</summary>
	/// <param name="pDigest">the base digest.</param>
	public Blake3Mac(Blake3Digest pDigest) {
		/* Store the digest */
		theDigest = pDigest;
	}

	public virtual string AlgorithmName {
		get {
			return theDigest.AlgorithmName + "Mac";
		}
	}

	public virtual void Init(ICipherParameters pParams) {
		ICipherParameters myParams = pParams;
		if (myParams is KeyParameter) {
			myParams = Blake3Parameters.Key(((KeyParameter)myParams).Key);
		}
		if (!(myParams is Blake3Parameters)) {
			throw new System.ArgumentException("Invalid parameter passed to Blake3Mac init - " + pParams.GetType().GetName());
		}
		Blake3Parameters myBlakeParams = (Blake3Parameters)myParams;
		if (myBlakeParams.GetKey() == null) {
			throw new System.ArgumentException("Blake3Mac requires a key parameter.");
		}
		/* Configure the digest */
		theDigest.Init(myBlakeParams);
	}

	public virtual int GetMacSize() {
		return theDigest.GetDigestSize();
	}

	public virtual void Update(byte @in) {
		theDigest.Update(@in);
	}

	public virtual void BlockUpdate(byte[] @in, int inOff, int len) {
		theDigest.BlockUpdate(@in, inOff, len);
	}

	public virtual int DoFinal(byte[] @out, int outOff) {
		return theDigest.DoFinal(@out, outOff);
	}

	public virtual void Reset() {
		theDigest.Reset();
	}
}
