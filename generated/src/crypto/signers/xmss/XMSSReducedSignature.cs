namespace Org.BouncyCastle.Crypto.Signers.Xmss;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using XmssParameters = Org.BouncyCastle.Crypto.Parameters.XmssParameters;

/// <summary>Reduced XMSS Signature.</summary>
internal partial class XmssReducedSignature {
	private readonly XmssParameters @params;

	private readonly byte[][] wotsPlusSignature;

	private readonly List<XmssNode> authPath;

	/// <summary>
	/// The size of the encoding <see cref="XmssReducedSignature.ToByteArray"/> produces for a parameter set: the len n-byte
	/// WOTS+ blocks followed by the h authentication path nodes. Read as well as written through
	/// here, so the layout the constructor takes an encoding apart on is the one toByteArray() and
	/// <c>encodeTo</c> lay down, rather than the same product written out a second time beside
	/// it. XMSSSignature puts its own head in front of this size and XMSSMTSignature takes it once
	/// per layer, both from here.
	/// </summary>
	internal static int SizeOf(XmssParameters @params) {
		return (@params.Len + @params.Height) * @params.TreeDigestSize;
	}

	public XmssReducedSignature(XmssReducedSignature.Builder builder) {
		@params = builder.@params;
		int n = @params.TreeDigestSize;
		int len = @params.Len;
		int height = @params.Height;
		byte[] reducedSignature = builder.reducedSignature;
		if (reducedSignature != null) {
			/* import */
			int position = builder.reducedSignatureOff;
			if (position < 0 || SizeOf(@params) > reducedSignature.Length - position) {
				throw new System.ArgumentException("signature has wrong size");
			}
			byte[][] wotsPlusSignature = new byte[len][];
			for (int i = 0; i < wotsPlusSignature.Length; i++) {
				wotsPlusSignature[i] = Arrays.CopyOfRange(reducedSignature, position, position + n);
				position += n;
			}
			this.wotsPlusSignature = wotsPlusSignature;
			List<XmssNode> nodeList = new ArrayList<XmssNode>();
			for (int i = 0; i < height; i++) {
				nodeList.Add(new XmssNode(i, Arrays.CopyOfRange(reducedSignature, position, position + n)));
				position += n;
			}
			authPath = nodeList;
		}
		else {
			/* set */
			byte[][] tmpSignature = builder.wotsPlusSignature;
			if (tmpSignature != null) {
				wotsPlusSignature = tmpSignature;
			}
			else {
				wotsPlusSignature = global::Org.BouncyCastle.Sharpen.Arrays.New<byte>(len, n);
			}
			List<XmssNode> tmpAuthPath = builder.authPath;
			if (tmpAuthPath != null) {
				if (tmpAuthPath.Size() != height) {
					throw new System.ArgumentException("size of authPath needs to be equal to height of tree");
				}
				authPath = tmpAuthPath;
			}
			else {
				authPath = new ArrayList<XmssNode>();
			}
		}
	}

	internal partial class Builder {
		/* mandatory */
		internal readonly XmssParameters @params;

		/* optional */
		internal byte[][] wotsPlusSignature = null;

		internal List<XmssNode> authPath = null;

		internal byte[] reducedSignature = null;

		internal int reducedSignatureOff = 0;

		public Builder(XmssParameters @params) {
			this.@params = @params;
		}

		public virtual XmssReducedSignature.Builder WithWOTSPlusSignature(byte[][] val) {
			wotsPlusSignature = val;
			return this;
		}

		public virtual XmssReducedSignature.Builder WithAuthPath(List<XmssNode> val) {
			authPath = val;
			return this;
		}

		/// <summary>
		/// Read signature || authentication path out of <c>in</c> starting at <c>position</c>,
		/// the read side of <c>encodeTo</c>.
		/// </summary>
		/// <param name="in">the encoding to read from.</param>
		/// <param name="position">where in it this reduced signature starts.</param>
		/// <remarks>
		/// <para>
		/// At an offset, rather than out of an array of its own, because that is the shape both
		/// callers are in: an XMSS signature encoding puts index || random in front of one of
		/// these and an XMSS^MT encoding lays down one per layer, so each of them had been cutting
		/// the region out with copyOfRange and handing it over to be cloned again - two copies of
		/// the whole payload, len WOTS+ blocks and h authentication path nodes, before the
		/// constructor copied it a third time into the blocks and nodes it keeps. Only that third
		/// copy is a copy of anything the built object holds.
		/// </para><para>
		/// Nothing of <c>in</c> is retained, so the caller keeps it; but it is read at
		/// <see cref="XmssReducedSignature.Builder.Build"/> rather than here, so a builder must not be held across a write to it.
		/// </para>
		/// </remarks>
		public virtual XmssReducedSignature.Builder WithReducedSignature(byte[] @in, int position) {
			reducedSignature = @in;
			reducedSignatureOff = position;
			return this;
		}

		public virtual XmssReducedSignature Build() {
			return new XmssReducedSignature(this);
		}
	}

	public virtual byte[] ToByteArray() {
		/* signature || authentication path */
		byte[] @out = new byte[SizeOf(@params)];
		EncodeTo(@out, 0);
		return @out;
	}

	/// <summary>Write signature || authentication path into <c>out</c> at <c>position</c>.</summary>
	/// <remarks>
	/// The encodings that carry one of these are filling a buffer of their own - XMSSSignature puts
	/// index || random in front of it, XMSSMTSignature lays one down per layer - so writing into the
	/// caller's buffer is what keeps a per-signature array out of the encoding: XMSSMTSignature had
	/// been building one per layer and copying it in, and both had been taking the defensive copies
	/// of the WOTS+ blocks and of every authentication path node on the way past.
	/// </remarks>
	internal virtual void EncodeTo(byte[] @out, int position) {
		int n = @params.TreeDigestSize;
		/* copy signature */
		for (int i = 0; i < wotsPlusSignature.Length; i++) {
			JavaSystem.Arraycopy(wotsPlusSignature[i], 0, @out, position, n);
			position += n;
		}
		/* copy authentication path */
		for (int i = 0; i < authPath.Size(); i++) {
			authPath.Get(i).EncodeTo(@out, position);
			position += n;
		}
	}

	public virtual XmssParameters GetParams() {
		return @params;
	}

	/// <summary>
	/// This signature's len n-byte WOTS+ blocks, by reference. The one caller chains from them and
	/// writes to neither the array nor a block of it, so handing them over lets nothing escape -
	/// the same terms <c>encodeTo</c> reads them on.
	/// </summary>
	public virtual byte[][] GetWOTSPlusSignature() {
		return wotsPlusSignature;
	}

	public virtual List<XmssNode> GetAuthPath() {
		return authPath;
	}
}
