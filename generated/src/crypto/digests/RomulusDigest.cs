namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using RomulusEngine = Org.BouncyCastle.Crypto.Engines.RomulusEngine;

/// <summary>
/// Romulus v1.3, based on the current round 3 submission, https://romulusae.github.io/romulus/
/// Reference C implementation: https://github.com/romulusae/romulus
/// Specification: https://csrc.nist.gov/CSRC/media/Projects/lightweight-cryptography/documents/finalist-round/updated-spec-doc/romulus-spec-final.pdf
/// </summary>
public partial class RomulusDigest : BufferBaseDigest {
	public partial class Friend {
		internal static readonly RomulusDigest.Friend INSTANCE = new RomulusDigest.Friend();

		internal Friend() {
		}
	}

	private readonly byte[] h = new byte[16];

	private readonly byte[] g = new byte[16];

	/*
	 * This file includes only the encryption function of SKINNY-128-384+ as required by Romulus-v1.3
	 */
	// Packing of data is done as follows (state[i][j] stands for row i and column j):
	// 0  1  2  3
	// 4  5  6  7
	// 8  9 10 11
	//12 13 14 15
	public RomulusDigest() : base(BufferBaseDigest.ProcessingBufferType.Immediate, 32) {
		DigestSize = 32;
		algorithmName = "Romulus Hash";
	}

	protected override void ProcessBytes(byte[] input, int inOff) {
		RomulusEngine.Hirose_128_128_256(RomulusDigest.Friend.INSTANCE, h, g, input, inOff);
	}

	protected override void Finish(byte[] output, int outOff) {
		Arrays.Fill(m_buf, m_bufPos, 31, unchecked((byte)(0)));
		m_buf[31] = (byte)(m_bufPos & 0x1f);
		h[0] = unchecked((byte)(h[0] ^ (2)));
		RomulusEngine.Hirose_128_128_256(RomulusDigest.Friend.INSTANCE, h, g, m_buf, 0);
		// Assign the output tag
		JavaSystem.Arraycopy(h, 0, output, outOff, 16);
		JavaSystem.Arraycopy(g, 0, output, 16 + outOff, 16);
	}

	public override void Reset() {
		base.Reset();
		Arrays.Clear(h);
		Arrays.Clear(g);
	}
}
