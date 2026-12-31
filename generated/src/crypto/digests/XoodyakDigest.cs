namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using XoodyakEngine = Org.BouncyCastle.Crypto.Engines.XoodyakEngine;

/// <summary>
/// Xoodyak v1, https://csrc.nist.gov/CSRC/media/Projects/lightweight-cryptography/documents/finalist-round/updated-spec-doc/xoodyak-spec-final.pdf
/// </summary>
/// <remarks>Xoodyak with reference to C Reference Impl from: https://github.com/XKCP/XKCP</remarks>
public partial class XoodyakDigest : BufferBaseDigest {
	public partial class Friend {
		internal static readonly XoodyakDigest.Friend INSTANCE = new XoodyakDigest.Friend();

		internal Friend() {
		}
	}

	private readonly byte[] state;

	private int phase;

	private const int mode = 1;

	// set as ModeHash
	private const int PhaseUp = 2;

	private const int PhaseDown = 1;

	private const int TAGLEN = 16;

	private int Cd;

	public XoodyakDigest() : base(BufferBaseDigest.ProcessingBufferType.Immediate, 16) {
		DigestSize = 32;
		state = new byte[48];
		algorithmName = "Xoodyak Hash";
		Reset();
	}

	protected override void ProcessBytes(byte[] input, int inOff) {
		if (phase != PhaseUp) {
			XoodyakEngine.Up(XoodyakDigest.Friend.INSTANCE, mode, state, 0);
		}
		XoodyakEngine.Down(XoodyakDigest.Friend.INSTANCE, mode, state, input, inOff, BlockSize, Cd);
		phase = PhaseDown;
		Cd = 0;
	}

	protected override void Finish(byte[] output, int outOff) {
		// the empty message is one empty block as well
		if (m_bufPos != 0 || Cd != 0) {
			if (phase != PhaseUp) {
				XoodyakEngine.Up(XoodyakDigest.Friend.INSTANCE, mode, state, 0);
			}
			XoodyakEngine.Down(XoodyakDigest.Friend.INSTANCE, mode, state, m_buf, 0, m_bufPos, Cd);
		}
		XoodyakEngine.Up(XoodyakDigest.Friend.INSTANCE, mode, state, 0x40);
		JavaSystem.Arraycopy(state, 0, output, outOff, TAGLEN);
		XoodyakEngine.Down(XoodyakDigest.Friend.INSTANCE, mode, state, null, 0, 0, 0);
		XoodyakEngine.Up(XoodyakDigest.Friend.INSTANCE, mode, state, 0);
		JavaSystem.Arraycopy(state, 0, output, outOff + TAGLEN, TAGLEN);
		phase = PhaseDown;
	}

	public override void Reset() {
		base.Reset();
		Arrays.Fill(state, unchecked((byte)(0)));
		phase = PhaseUp;
		Cd = 0x03;
	}
}
