namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Bytes = Org.BouncyCastle.Utilities.Bytes;
using PhotonBeetleEngine = Org.BouncyCastle.Crypto.Engines.PhotonBeetleEngine;

/// <summary>
/// Photon-Beetle, https://www.isical.ac.in/~lightweight/beetle/
/// https://csrc.nist.gov/CSRC/media/Projects/lightweight-cryptography/documents/finalist-round/updated-spec-doc/photon-beetle-spec-final.pdf
/// </summary>
/// <remarks>
/// Photon-Beetle with reference to C Reference Impl from: https://github.com/PHOTON-Beetle/Software
/// </remarks>
public partial class PhotonBeetleDigest : BufferBaseDigest {
	public partial class Friend {
		internal static readonly PhotonBeetleDigest.Friend INSTANCE = new PhotonBeetleDigest.Friend();

		internal Friend() {
		}
	}

	private readonly byte[] state;

	private const int SQUEEZE_RATE_INBYTES = 16;

	private const int D = 8;

	private int blockCount;

	public PhotonBeetleDigest() : base(BufferBaseDigest.ProcessingBufferType.Buffered, 4) {
		DigestSize = 32;
		state = new byte[DigestSize];
		algorithmName = "Photon-Beetle Hash";
		blockCount = 0;
	}

	protected override void ProcessBytes(byte[] input, int inOff) {
		if (blockCount < 4) {
			JavaSystem.Arraycopy(input, inOff, state, blockCount << 2, BlockSize);
		}
		else {
			PhotonBeetleEngine.PhotonPermutation(PhotonBeetleDigest.Friend.INSTANCE, state);
			Bytes.XorTo(BlockSize, input, inOff, state);
		}
		blockCount++;
	}

	protected override void Finish(byte[] output, int outOff) {
		int LAST_THREE_BITS_OFFSET = 5;
		if (m_bufPos == 0 && blockCount == 0) {
			state[DigestSize - 1] = unchecked((byte)(state[DigestSize - 1] ^ (1 << LAST_THREE_BITS_OFFSET)));
		}
		else if (blockCount < 4) {
			JavaSystem.Arraycopy(m_buf, 0, state, blockCount << 2, m_bufPos);
			int length = (blockCount << 2) + m_bufPos;
			if (length < SQUEEZE_RATE_INBYTES) {
				state[length] = unchecked((byte)(state[length] ^ (0x01)));
				// ozs
			}
			state[DigestSize - 1] = unchecked((byte)(state[DigestSize - 1] ^ ((length < SQUEEZE_RATE_INBYTES ? 1 : 2) << LAST_THREE_BITS_OFFSET)));
		}
		else if (blockCount == 4 && m_bufPos == 0) {
			state[DigestSize - 1] = unchecked((byte)(state[DigestSize - 1] ^ ((sbyte)(unchecked((byte)(2))) << LAST_THREE_BITS_OFFSET)));
		}
		else {
			PhotonBeetleEngine.PhotonPermutation(PhotonBeetleDigest.Friend.INSTANCE, state);
			Bytes.XorTo(m_bufPos, m_buf, state);
			if (m_bufPos < BlockSize) {
				state[m_bufPos] = unchecked((byte)(state[m_bufPos] ^ (0x01)));
				// ozs
			}
			state[DigestSize - 1] = unchecked((byte)(state[DigestSize - 1] ^ ((sbyte)(m_bufPos % BlockSize == 0 ? unchecked((byte)(1)) : unchecked((byte)(2))) << LAST_THREE_BITS_OFFSET)));
		}
		PhotonBeetleEngine.PhotonPermutation(PhotonBeetleDigest.Friend.INSTANCE, state);
		JavaSystem.Arraycopy(state, 0, output, outOff, SQUEEZE_RATE_INBYTES);
		PhotonBeetleEngine.PhotonPermutation(PhotonBeetleDigest.Friend.INSTANCE, state);
		JavaSystem.Arraycopy(state, 0, output, outOff + SQUEEZE_RATE_INBYTES, SQUEEZE_RATE_INBYTES);
	}

	public override void Reset() {
		base.Reset();
		Arrays.Fill(state, unchecked((byte)(0)));
		blockCount = 0;
	}
}
