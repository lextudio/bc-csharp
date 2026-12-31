namespace Org.BouncyCastle.Crypto.Utilities;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>
/// A SecureRandom that maintains a journal of its output.
/// This can be used to recreate an output that was based on randomness
/// For the transcript to be reusable, the order of the requests for randomness during recreation must be consistent with the initial requests and no other sources of randomness may be used.
/// </summary>
public partial class JournalingSecureRandom : SecureRandom {
	private static byte[] EMPTY_TRANSCRIPT = new byte[0];

	private readonly SecureRandom @base;

	private JournalingSecureRandom.TranscriptStream tOut = new JournalingSecureRandom.TranscriptStream();

	private byte[] transcript;

	private int index = 0;

	/// <summary>Default constructor that takes an arbitrary SecureRandom as initial random</summary>
	public JournalingSecureRandom() : this(CryptoServicesRegistrar.SecureRandom) {
	}

	/// <summary>Base constructor - no prior transcript.</summary>
	/// <param name="random">source of randomness we will be journaling.</param>
	public JournalingSecureRandom(SecureRandom random) {
		this.@base = random;
		this.transcript = EMPTY_TRANSCRIPT;
	}

	/// <summary>
	/// Constructor with a prior transcript. Both the transcript used and
	/// any new randomness are journaled.
	/// </summary>
	/// <param name="transcript">initial transcript of randomness.</param>
	/// <param name="random">source of randomness we will be journaling when the transcript runs out.</param>
	public JournalingSecureRandom(byte[] transcript, SecureRandom random) {
		this.@base = random;
		this.transcript = Arrays.Clone(transcript);
	}

	/// <summary>
	/// Fill bytes with random data, journaling the random data before returning or re-use previously used random data, depending on the state of the transcript.
	/// </summary>
	/// <param name="bytes">a block of bytes to be filled with random data.</param>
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

	/// <summary>Clear the internals</summary>
	public virtual void Clear() {
		Arrays.Fill(transcript, unchecked((byte)(0)));
		tOut.Clear();
	}

	/// <summary>Resets the index to zero such that the randomness will now be reused</summary>
	public virtual void Reset() {
		index = 0;
		if (index == transcript.Length) {
			transcript = tOut.ToByteArray();
		}
		tOut.Reset();
	}

	/// <summary>Return the transcript so far,</summary>
	/// <value>a copy of the randomness produced so far.</value>
	public virtual byte[] Transcript {
		get {
			return tOut.ToByteArray();
		}
	}

	/// <summary>
	/// Return the full transcript, such as would be needed to create a copy of this JournalingSecureRandom,
	/// </summary>
	/// <value>a copy of the original transcript on construction, plus any randomness added since.</value>
	public virtual byte[] FullTranscript {
		get {
			if (index == transcript.Length) {
				return tOut.ToByteArray();
			}
			return Arrays.Clone(transcript);
		}
	}

	internal partial class TranscriptStream : ByteArrayOutputStream {
		internal virtual void Clear() {
			Arrays.Fill(buf, unchecked((byte)(0)));
		}
	}
}
