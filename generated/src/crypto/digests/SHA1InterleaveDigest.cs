namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using IMemoable = Org.BouncyCastle.Utilities.IMemoable;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;

/// <summary>
/// Implementation of the SHA_Interleave function from RFC 2945, section 3.1, as used by
/// SRP-SHA1 to produce a session key twice the length of a regular SHA-1 hash.
/// </summary>
/// <remarks>
/// The complete input is buffered until <see cref="Sha1InterleaveDigest.DoFinal"/> is called: leading
/// zero bytes are removed, a further leading byte is removed if the remaining length is odd,
/// the even-numbered and odd-numbered bytes are then hashed separately with SHA-1, and the
/// two hashes are interleaved to form the 40 byte result.
/// </remarks>
public partial class Sha1InterleaveDigest : IDigest, IMemoable {
	private const int DIGEST_LENGTH = 40;

	private readonly Sha1InterleaveDigest.OpenByteArrayOutputStream bOut = new Sha1InterleaveDigest.OpenByteArrayOutputStream();

	public Sha1InterleaveDigest() {
	}

	/// <summary>Copy constructor. This will copy the state of the provided message digest.</summary>
	public Sha1InterleaveDigest(Sha1InterleaveDigest t) {
		t.bOut.CopyTo(bOut);
	}

	public virtual string AlgorithmName {
		get {
			return "SHA1-INTERLEAVE";
		}
	}

	public virtual int GetDigestSize() {
		return DIGEST_LENGTH;
	}

	public virtual void Update(byte @in) {
		bOut.Write((sbyte)@in);
	}

	public virtual void BlockUpdate(byte[] @in, int inOff, int len) {
		bOut.Write(@in, inOff, len);
	}

	public virtual int DoFinal(byte[] @out, int outOff) {
		if (@out.Length - outOff < DIGEST_LENGTH) {
			throw new OutputLengthException("output buffer too short");
		}
		byte[] input = bOut.ToByteArray();
		// remove all leading zero bytes; if the remaining length is odd, also
		// remove the first byte (RFC 2945, section 3.1).
		int start = 0;
		while (start < input.Length && input[start] == 0) {
			start++;
		}
		if (((input.Length - start) & 1) != 0) {
			start++;
		}
		int half = (input.Length - start) / 2;
		Sha1Digest sha = new Sha1Digest();
		byte[] g = new byte[20];
		byte[] h = new byte[20];
		for (int i = 0; i != half; i++) {
			sha.Update(input[start + 2 * i]);
		}
		sha.DoFinal(g, 0);
		for (int i = 0; i != half; i++) {
			sha.Update(input[start + 2 * i + 1]);
		}
		sha.DoFinal(h, 0);
		for (int i = 0; i != 20; i++) {
			@out[outOff + 2 * i] = g[i];
			@out[outOff + 2 * i + 1] = h[i];
		}
		Arrays.Clear(input);
		Arrays.Clear(g);
		Arrays.Clear(h);
		Reset();
		return DIGEST_LENGTH;
	}

	public virtual void Reset() {
		bOut.Reset();
	}

	public virtual IMemoable Copy() {
		return new Sha1InterleaveDigest(this);
	}

	public virtual void Reset(IMemoable other) {
		Sha1InterleaveDigest d = (Sha1InterleaveDigest)other;
		bOut.Reset();
		d.bOut.CopyTo(bOut);
	}

	internal partial class OpenByteArrayOutputStream : ByteArrayOutputStream {
		public override void Reset() {
			base.Reset();
			Arrays.Clear(buf);
		}

		internal virtual void CopyTo(Sha1InterleaveDigest.OpenByteArrayOutputStream other) {
			other.Write(buf, 0, this.Size());
		}
	}
}
