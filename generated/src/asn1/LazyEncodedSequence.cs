namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/// <summary>Note: this class is for processing DER/DL encoded sequences only.</summary>
internal partial class LazyEncodedSequence : Asn1Sequence {
	private byte[] encoded;

	private readonly int contentsDepth;

	internal LazyEncodedSequence(byte[] encoded, int contentsDepth) {
		// NOTE: Initially, the actual 'elements' will be empty
		if (null == encoded) {
			throw new System.ArgumentNullException(null, "'encoded' cannot be null");
		}
		this.encoded = encoded;
		this.contentsDepth = contentsDepth;
	}

	public override Asn1Encodable GetObjectAt(int index) {
		Force();
		return base.GetObjectAt(index);
	}

	public override Enumeration<object> Objects {
		get {
			byte[] encoded = GetContents();
			if (null != encoded) {
				return new LazyConstructionEnumeration(encoded, contentsDepth);
			}
			return base.Objects;
		}
	}

	public override int GetHashCode() {
		Force();
		return base.GetHashCode();
	}

	public override global::Org.BouncyCastle.Sharpen.Iterator<Asn1Encodable> Iterator() {
		Force();
		return base.Iterator();
	}

	public override int Count {
		get {
			Force();
			return base.Count;
		}
	}

	public override Asn1Encodable[] ToArray() {
		Force();
		return base.ToArray();
	}

	internal override Asn1Encodable[] ToArrayInternal() {
		Force();
		return base.ToArrayInternal();
	}

	internal override int EncodedLength(bool withTag) {
		byte[] encoded = GetContents();
		if (null != encoded) {
			return Asn1OutputStream.GetLengthOfEncodingDL(withTag, encoded.Length);
		}
		return base.ToDLObject().EncodedLength(withTag);
	}

	internal override void Encode(Asn1OutputStream @out, bool withTag) {
		byte[] encoded = GetContents();
		if (null != encoded) {
			@out.WriteEncodingDL(withTag, IBerTags.Constructed | IBerTags.Sequence, encoded);
			return;
		}
		base.ToDLObject().Encode(@out, withTag);
	}

	internal override DerBitString ToASN1BitString() {
		return ((Asn1Sequence)ToDLObject()).ToASN1BitString();
	}

	internal override Asn1External ToASN1External() {
		return ((Asn1Sequence)ToDLObject()).ToASN1External();
	}

	internal override Asn1OctetString ToASN1OctetString() {
		return ((Asn1Sequence)ToDLObject()).ToASN1OctetString();
	}

	internal override Asn1Set ToASN1Set() {
		return ((Asn1Sequence)ToDLObject()).ToASN1Set();
	}

	internal override Asn1Object ToDERObject() {
		Force();
		return base.ToDERObject();
	}

	internal override Asn1Object ToDLObject() {
		Force();
		return base.ToDLObject();
	}

	private void Force() {
		lock (this) {
			if (null != encoded) {
				Asn1InputStream aIn = new Asn1InputStream(encoded, true, contentsDepth);
				try {
					Asn1EncodableVector v = aIn.ReadVector();
					aIn.Close();
					this.elements = v.TakeElements();
					this.encoded = null;
				}
				catch (System.IO.IOException e) {
					throw new Asn1ParsingException("malformed ASN.1: " + Strings.Of(e), e);
				}
			}
		}
	}

	private byte[] GetContents() {
		lock (this) {
			return encoded;
		}
	}
}
