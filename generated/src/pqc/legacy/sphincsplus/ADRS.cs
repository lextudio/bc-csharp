namespace Org.BouncyCastle.Pqc.Crypto.SphincsPlus;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

internal partial class Adrs {
	internal const int WOTS_HASH = 0;

	internal const int WOTS_PK = 1;

	internal const int TREE = 2;

	internal const int FORS_TREE = 3;

	internal const int FORS_PK = 4;

	internal const int WOTS_PRF = 5;

	internal const int FORS_PRF = 6;

	internal const int OFFSET_LAYER = 0;

	internal const int OFFSET_TREE = 4;

	internal const int OFFSET_TREE_HGT = 24;

	internal const int OFFSET_TREE_INDEX = 28;

	internal const int OFFSET_TYPE = 16;

	internal const int OFFSET_KP_ADDR = 20;

	internal const int OFFSET_CHAIN_ADDR = 24;

	internal const int OFFSET_HASH_ADDR = 28;

	internal readonly byte[] value = new byte[32];

	internal Adrs() {
	}

	internal Adrs(Adrs adrs) {
		JavaSystem.Arraycopy(adrs.value, 0, this.value, 0, adrs.value.Length);
	}

	public virtual void SetLayerAddress(uint layer) {
		int layer_ = unchecked((int)(layer));
		Pack.IntToBigEndian(layer_, value, OFFSET_LAYER);
	}

	public virtual uint GetLayerAddress() {
		return unchecked((uint)(Pack.BigEndianToInt(value, OFFSET_LAYER)));
	}

	public virtual void SetTreeAddress(ulong tree) {
		long tree_ = unchecked((long)(tree));
		// tree address is 12 bytes
		Pack.LongToBigEndian(tree_, value, OFFSET_TREE + 4);
	}

	public virtual ulong GetTreeAddress() {
		return unchecked((ulong)(Pack.BigEndianToLong(value, OFFSET_TREE + 4)));
	}

	public virtual void SetTreeHeight(uint height) {
		int height_ = unchecked((int)(height));
		Pack.IntToBigEndian(height_, value, OFFSET_TREE_HGT);
	}

	public virtual void SetTreeIndex(uint index) {
		int index_ = unchecked((int)(index));
		Pack.IntToBigEndian(index_, value, OFFSET_TREE_INDEX);
	}

	public virtual uint GetTreeIndex() {
		return unchecked((uint)(Pack.BigEndianToInt(value, OFFSET_TREE_INDEX)));
	}

	// resets part of value to zero in line with 2.7.3
	public virtual void SetTypeAndClear(uint type) {
		int type_ = unchecked((int)(type));
		Pack.IntToBigEndian(type_, value, OFFSET_TYPE);
		Arrays.Fill(value, 20, value.Length, unchecked((byte)(0)));
	}

	public virtual void ChangeType(int type) {
		Pack.IntToBigEndian(type, value, OFFSET_TYPE);
	}

	public virtual void SetKeyPairAddress(uint keyPairAddr) {
		int keyPairAddr_ = unchecked((int)(keyPairAddr));
		Pack.IntToBigEndian(keyPairAddr_, value, OFFSET_KP_ADDR);
	}

	public virtual uint GetKeyPairAddress() {
		return unchecked((uint)(Pack.BigEndianToInt(value, OFFSET_KP_ADDR)));
	}

	public virtual void SetHashAddress(uint hashAddr) {
		int hashAddr_ = unchecked((int)(hashAddr));
		Pack.IntToBigEndian(hashAddr_, value, OFFSET_HASH_ADDR);
	}

	public virtual void SetChainAddress(uint chainAddr) {
		int chainAddr_ = unchecked((int)(chainAddr));
		Pack.IntToBigEndian(chainAddr_, value, OFFSET_CHAIN_ADDR);
	}
}
