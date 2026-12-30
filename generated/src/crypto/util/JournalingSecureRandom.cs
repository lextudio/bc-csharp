namespace Org.BouncyCastle.Crypto.Utilities;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/*
 * A SecureRandom that maintains a journal of its output.
 * This can be used to recreate an output that was based on randomness
 * For the transcript to be reusable, the order of the requests for randomness during recreation must be consistent with the initial requests and no other sources of randomness may be used.
 */
public partial class JournalingSecureRandom : SecureRandom {
	private static byte[] EMPTY_TRANSCRIPT = new byte[0];

	private readonly SecureRandom @base;

	private JournalingSecureRandom.TranscriptStream tOut = new JournalingSecureRandom.TranscriptStream();

	private byte[] transcript;

	private int index = 0;

	/*
	 * Default constructor that takes an arbitrary SecureRandom as initial random
	 */
	public JournalingSecureRandom() : this(CryptoServicesRegistrar.GetSecureRandom()) {
	}

	/*
	 * Base constructor - no prior transcript.
	 *
	 * @param random source of randomness we will be journaling.
	 */
	public JournalingSecureRandom(SecureRandom random) {
		this.@base = random;
		this.transcript = EMPTY_TRANSCRIPT;
	}

	/*
	 * Constructor with a prior transcript. Both the transcript used and
	 * any new randomness are journaled.
	 *
	 * @param transcript initial transcript of randomness.
	 * @param random     source of randomness we will be journaling when the transcript runs out.
	 */
	public JournalingSecureRandom(byte[] transcript, SecureRandom random) {
		this.@base = random;
		this.transcript = Arrays.Clone(transcript);
	}

	/*
	 * Fill bytes with random data, journaling the random data before returning or re-use previously used random data, depending on the state of the transcript.
	 *
	 * @param bytes a block of bytes to be filled with random data.
	 */
	public sealed override void NextBytes(byte[] bytes) {
		if (index >= transcript.Length) {
			@base.NextBytes(bytes);
		}
		else {
			int i = 0;
			while (i != bytes.Length) {
				if (index < transcript.Length) {
					bytes[i] = transcript[index++];
				}
				else {
					break;
				}
				i++;
			}
			if (i != bytes.Length) {
				byte[] extra = new byte[bytes.Length - i];
				@base.NextBytes(extra);
				JavaSystem.Arraycopy(extra, 0, bytes, i, extra.Length);
			}
		}
		try {
			tOut.Write(bytes);
		}
		catch (System.IO.IOException e) {
			throw Exceptions.IllegalStateException("unable to record transcript", e);
		}
	}

	/*
	 * Clear the internals
	 */
	public virtual void Clear() {
		Arrays.Fill(transcript, unchecked((byte)(0)));
		tOut.Clear();
	}

	/*
	 * Resets the index to zero such that the randomness will now be reused
	 */
	public virtual void Reset() {
		index = 0;
		if (index == transcript.Length) {
			transcript = tOut.ToByteArray();
		}
		tOut.Reset();
	}

	/*
	 * Return the transcript so far,
	 *
	 * @return a copy of the randomness produced so far.
	 */
	public virtual byte[] GetTranscript() {
		return tOut.ToByteArray();
	}

	/*
	 * Return the full transcript, such as would be needed to create a copy of this JournalingSecureRandom,
	 *
	 * @return a copy of the original transcript on construction, plus any randomness added since.
	 */
	public virtual byte[] GetFullTranscript() {
		if (index == transcript.Length) {
			return tOut.ToByteArray();
		}
		return Arrays.Clone(transcript);
	}

	internal partial class TranscriptStream : ByteArrayOutputStream {
		internal virtual void Clear() {
			Arrays.Fill(buf, unchecked((byte)(0)));
		}
	}
}
