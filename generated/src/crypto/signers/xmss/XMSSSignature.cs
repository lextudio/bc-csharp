namespace Org.BouncyCastle.Crypto.Signers.Xmss;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using IEncodable = Org.BouncyCastle.Utilities.IEncodable;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using XmssParameters = Org.BouncyCastle.Crypto.Parameters.XmssParameters;

/// <summary>XMSS Signature.</summary>
internal sealed partial class XmssSignature : XmssReducedSignature, IEncodable {
	private const int INDEX_SIZE = 4;

	private readonly int index;

	private readonly byte[] random;

	/// <summary>
	/// The size of the encoding <see cref="XmssSignature.GetEncoded"/> produces for a parameter set: a four byte
	/// index and the n-byte randomizer in front of what XMSSReducedSignature writes. Read as well
	/// as written through here, so <see cref="XmssSignature.Builder.WithSignature"/> takes an encoding apart on the
	/// layout toByteArray() lays down rather than on a second copy of it. Named for the encoding
	/// rather than called sizeOf, which would hide the superclass method it is built on.
	/// </summary>
	internal static int EncodedSizeOf(XmssParameters @params) {
		return INDEX_SIZE + @params.TreeDigestSize + XmssReducedSignature.SizeOf(@params);
	}

	private XmssSignature(XmssSignature.Builder builder) : base(builder) {
		index = builder.index;
		int n = GetParams().TreeDigestSize;
		random = XmssUtil.ValidateOrAllocate(builder.random, n, "random");
	}

	public byte[] GetEncoded() {
		return ToByteArray();
	}

	public partial class Builder : XmssReducedSignature.Builder {
		internal readonly XmssParameters @params;

		/* optional */
		internal int index = 0;

		internal byte[] random = null;

		public Builder(XmssParameters @params) : base(@params) {
			this.@params = @params;
		}

		public virtual XmssSignature.Builder WithIndex(int val) {
			index = val;
			return this;
		}

		public virtual XmssSignature.Builder WithRandom(byte[] val) {
			random = Arrays.Clone(val);
			return this;
		}

		public virtual XmssSignature.Builder WithSignature(byte[] val) {
			int n = @params.TreeDigestSize;
			if (val.Length != XmssSignature.EncodedSizeOf(@params)) {
				/* an XMSS signature is a fixed-size encoding - anything longer or shorter, in
				 * particular a valid signature carrying trailing data, is not a signature for
				 * these parameters (RFC 8391 sec. 4.1.8). XMSSMTSignature checks the same way. */
				throw new System.ArgumentException("signature has wrong size");
			}
			int position = 0;
			/* extract index */
			index = Pack.BigEndianToInt(val, position);
			/* the four index bytes are read as a signed int, so an encoding that arrived from
			 * somewhere else can name a leaf this tree does not have, or a negative one. Refused
			 * here as XMSSMTSignature refuses it, rather than left to fail further in: the two
			 * halves of one scheme disagreed about whether an index outside the tree is a signature
			 * that will not decode or one that does not verify. Both answers reach a verifier as
			 * false - XMSSEngine.verifySignature catches RuntimeException around this decode - so
			 * what changes is where it is decided and what a caller building a signature by hand is
			 * told. isIndexValid raises rather than returns for the negative case; that is inside
			 * the same catch. */
			if (!XmssUtil.IsIndexValid(@params.Height, index)) {
				throw new System.ArgumentException("index out of bounds");
			}
			position += INDEX_SIZE;
			/* extract random */
			random = Arrays.CopyOfRange(val, position, position + n);
			position += n;
			WithReducedSignature(val, position);
			return this;
		}

		public override XmssSignature Build() {
			return new XmssSignature(this);
		}
	}

	/// <remarks>Deprecated. use getEncoded() this method will become private.</remarks>
	public override byte[] ToByteArray() {
		/* index || random || signature || authentication path */
		int n = GetParams().TreeDigestSize;
		byte[] @out = new byte[EncodedSizeOf(GetParams())];
		int position = 0;
		/* copy index */
		Pack.IntToBigEndian(index, @out, position);
		position += INDEX_SIZE;
		/* copy random */
		JavaSystem.Arraycopy(random, 0, @out, position, random.Length);
		position += n;
		/* copy signature || authentication path */
		EncodeTo(@out, position);
		return @out;
	}

	public int GetIndex() {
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
}
