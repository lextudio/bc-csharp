namespace Org.BouncyCastle.Crypto.Signers.SlhDsa;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

public partial class Adrs {
	internal const int WotsHash = 0;

	internal const int WotsPK = 1;

	internal const int Tree = 2;

	internal const int ForsTree = 3;

	internal const int ForsPK = 4;

	internal const int WotsPrf = 5;

	internal const int ForsPrf = 6;

	internal const int OffsetLayer = 0;

	internal const int OffsetTree = 4;

	internal const int OffsetTreeHgt = 24;

	internal const int OffsetTreeIndex = 28;

	internal const int OffsetType = 16;

	internal const int OffsetKPAddr = 20;

	internal const int OffsetChainAddr = 24;

	internal const int OffsetHashAddr = 28;

	internal readonly byte[] m_value = new byte[32];

	internal Adrs() {
	}

	internal Adrs(Adrs adrs) {
		JavaSystem.Arraycopy(adrs.m_value, 0, this.m_value, 0, adrs.m_value.Length);
	}

	public virtual void SetLayerAddress(uint layer) {
		int layer_ = unchecked((int)(layer));
		Pack.IntToBigEndian(layer_, m_value, OffsetLayer);
	}

	public virtual int GetLayerAddress() {
		return Pack.BigEndianToInt(m_value, OffsetLayer);
	}

	public virtual void SetTreeAddress(ulong tree) {
		long tree_ = unchecked((long)(tree));
		// tree address is 12 bytes
		Pack.LongToBigEndian(tree_, m_value, OffsetTree + 4);
	}

	public virtual long GetTreeAddress() {
		return Pack.BigEndianToLong(m_value, OffsetTree + 4);
	}

	public virtual void SetTreeHeight(uint height) {
		int height_ = unchecked((int)(height));
		Pack.IntToBigEndian(height_, m_value, OffsetTreeHgt);
	}

	public virtual void SetTreeIndex(uint index) {
		int index_ = unchecked((int)(index));
		Pack.IntToBigEndian(index_, m_value, OffsetTreeIndex);
	}

	public virtual uint GetTreeIndex() {
		return unchecked((uint)(Pack.BigEndianToInt(m_value, OffsetTreeIndex)));
	}

	// resets part of value to zero in line with 2.7.3
	public virtual void SetTypeAndClear(uint type) {
		int type_ = unchecked((int)(type));
		Pack.IntToBigEndian(type_, m_value, OffsetType);
		Arrays.Fill(m_value, 20, m_value.Length, unchecked((byte)(0)));
	}

	public virtual void ChangeType(int type) {
		Pack.IntToBigEndian(type, m_value, OffsetType);
	}

	public virtual void SetKeyPairAddress(uint keyPairAddr) {
		int keyPairAddr_ = unchecked((int)(keyPairAddr));
		Pack.IntToBigEndian(keyPairAddr_, m_value, OffsetKPAddr);
	}

	public virtual uint GetKeyPairAddress() {
		return unchecked((uint)(Pack.BigEndianToInt(m_value, OffsetKPAddr)));
	}

	public virtual void SetHashAddress(uint hashAddr) {
		int hashAddr_ = unchecked((int)(hashAddr));
		Pack.IntToBigEndian(hashAddr_, m_value, OffsetHashAddr);
	}

	public virtual void SetChainAddress(uint chainAddr) {
		int chainAddr_ = unchecked((int)(chainAddr));
		Pack.IntToBigEndian(chainAddr_, m_value, OffsetChainAddr);
	}
}
