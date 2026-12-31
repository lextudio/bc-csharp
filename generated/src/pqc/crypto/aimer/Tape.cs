namespace Org.BouncyCastle.Pqc.Crypto.Aimer;

using Org.BouncyCastle.Sharpen;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;

/// <summary>Tape structure for MPC party's state in AIMER</summary>
internal partial class Tape {
	internal readonly long[] ptShare;

	// GF element (2 longs)
	internal readonly long[][] tShares;

	// [AIMER_L][aim2NumWordsField] GF elements
	internal readonly long[] aShare;

	// GF element (2 longs)
	internal readonly long[] cShare;

	// GF element (2 longs)
	internal int aim2NumWordsField;

	public Tape(AIMerParameters @params) {
		aim2NumWordsField = @params.Aim2NumWordsField;
		this.ptShare = new long[aim2NumWordsField];
		this.tShares = Arrays.New<long>(@params.AimerL, aim2NumWordsField);
		this.aShare = new long[aim2NumWordsField];
		this.cShare = new long[aim2NumWordsField];
	}

	public virtual void FromBytes(byte[] bytes, int offset) {
		int move = aim2NumWordsField << 3;
		Pack.LittleEndianToLong(bytes, offset, ptShare);
		offset += move;
		// tShares
		for (int i = 0; i < tShares.Length; i++) {
			Pack.LittleEndianToLong(bytes, offset, tShares[i]);
			offset += move;
		}
		// aShare
		Pack.LittleEndianToLong(bytes, offset, aShare);
		offset += move;
		// cShare
		Pack.LittleEndianToLong(bytes, offset, cShare);
	}

	public virtual void FromBytes(ShakeDigest digest) {
		int bufSize = aim2NumWordsField << 3;
		byte[] buf = new byte[bufSize];
		digest.Output(buf, 0, bufSize);
		Pack.LittleEndianToLong(buf, 0, ptShare);
		// tShares
		for (int i = 0; i < tShares.Length; i++) {
			digest.Output(buf, 0, bufSize);
			Pack.LittleEndianToLong(buf, 0, tShares[i]);
		}
		// aShare
		digest.Output(buf, 0, bufSize);
		Pack.LittleEndianToLong(buf, 0, aShare);
		// cShare
		digest.Output(buf, 0, bufSize);
		Pack.LittleEndianToLong(buf, 0, cShare);
	}
}
