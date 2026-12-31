namespace Org.BouncyCastle.Crypto.Signers.Xmss;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using IEncodable = Org.BouncyCastle.Utilities.IEncodable;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using XmssmtParameters = Org.BouncyCastle.Crypto.Parameters.XmssmtParameters;

/// <summary>XMSS^MT Signature.</summary>
internal sealed partial class XmssmtSignature : IEncodable {
	private readonly XmssmtParameters @params;

	private readonly long index;

	private readonly byte[] random;

	private readonly List<XmssReducedSignature> reducedSignatures;

	/// <summary>
	/// The width of the index field: the fewest whole bytes that hold a leaf index of a hypertree
	/// of this height. The private key encoding measures its own index field the same way, in
	/// XMSSPrivateKeyCodec, which is in another package and so cannot share this one.
	/// </summary>
	internal static int IndexSizeOf(XmssmtParameters @params) {
		return (int)JavaMath.Ceil(@params.GetHeight() / 8.0);
	}

	/// <summary>
	/// The size of the encoding <see cref="XmssmtSignature.ToByteArray"/> produces for a parameter set: the index and
	/// the n-byte randomizer in front of one reduced signature per layer. Read as well as written
	/// through here, so the constructor takes an encoding apart on the layout toByteArray() lays
	/// down rather than on a second copy of it, and the per-layer size both of them step by is the
	/// one XMSSReducedSignature itself measures - of the parameters of a single layer's tree, which
	/// is what <c>getXMSSParameters()</c> carries.
	/// </summary>
	internal static int EncodedSizeOf(XmssmtParameters @params) {
		return IndexSizeOf(@params) + @params.GetTreeDigestSize() + XmssReducedSignature.SizeOf(@params.XMSSParameters) * @params.Layers;
	}

	private XmssmtSignature(XmssmtSignature.Builder builder) {
		@params = builder.@params;
		int n = @params.GetTreeDigestSize();
		byte[] signature = builder.signature;
		if (signature != null) {
			/* import */
			int indexSize = IndexSizeOf(@params);
			int reducedSignatureSizeSingle = XmssReducedSignature.SizeOf(@params.XMSSParameters);
			if (signature.Length != EncodedSizeOf(@params)) {
				throw new System.ArgumentException("signature has wrong size");
			}
			int position = 0;
			index = Pack.BigEndianToLong_Low(signature, position, indexSize);
			if (!XmssUtil.IsIndexValid(@params.GetHeight(), index)) {
				throw new System.ArgumentException("index out of bounds");
			}
			position += indexSize;
			random = Arrays.CopyOfRange(signature, position, position + n);
			position += n;
			reducedSignatures = new ArrayList<XmssReducedSignature>();
			while (position < signature.Length) {
				XmssReducedSignature xmssSig = (new XmssReducedSignature.Builder(@params.XMSSParameters)).WithReducedSignature(signature, position).Build();
				reducedSignatures.Add(xmssSig);
				position += reducedSignatureSizeSingle;
			}
		}
		else {
			/* set */
			index = builder.index;
			random = XmssUtil.ValidateOrAllocate(builder.random, n, "random");
			reducedSignatures = new ArrayList<XmssReducedSignature>();
		}
	}

	public byte[] GetEncoded() {
		return ToByteArray();
	}

	public partial class Builder {
		/* mandatory */
		internal readonly XmssmtParameters @params;

		/* optional */
		internal long index = 0L;

		internal byte[] random = null;

		internal byte[] signature = null;

		public Builder(XmssmtParameters @params) {
			this.@params = @params;
		}

		public virtual XmssmtSignature.Builder WithIndex(long val) {
			index = val;
			return this;
		}

		public virtual XmssmtSignature.Builder WithRandom(byte[] val) {
			random = Arrays.Clone(val);
			return this;
		}

		public virtual XmssmtSignature.Builder WithSignature(byte[] val) {
			signature = Arrays.Clone(val);
			return this;
		}

		public virtual XmssmtSignature Build() {
			return new XmssmtSignature(this);
		}
	}

	public byte[] ToByteArray() {
		/* index || random || reduced signatures */
		int n = @params.GetTreeDigestSize();
		int indexSize = IndexSizeOf(@params);
		int reducedSignatureSizeSingle = XmssReducedSignature.SizeOf(@params.XMSSParameters);
		byte[] @out = new byte[EncodedSizeOf(@params)];
		int position = 0;
		/* copy index - indexSize is 1..8 for every height the parameters admit (2..62) */
		Pack.LongToBigEndian_Low(index, @out, position, indexSize);
		position += indexSize;
		/* copy random */
		JavaSystem.Arraycopy(random, 0, @out, position, random.Length);
		position += n;
		/* copy reduced signatures */
		foreach (XmssReducedSignature reducedSignature in reducedSignatures) {
			reducedSignature.EncodeTo(@out, position);
			position += reducedSignatureSizeSingle;
		}
		return @out;
	}

	public long GetIndex() {
		return index;
	}

	/// <summary>
	/// This signature's randomizer r, by reference. XMSSEngine is the only caller and copies it
	/// straight into the H_msg key it builds, so the clone this used to return protected nothing:
	/// the class is package-private, the field is written once at construction and never after, and
	/// the one caller only reads it. A new caller must not write to what it gets back.
	/// </summary>
	internal byte[] GetRandom() {
		return random;
	}

	public List<XmssReducedSignature> GetReducedSignatures() {
		return reducedSignatures;
	}
}
