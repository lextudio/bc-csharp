namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1ParsingException = Org.BouncyCastle.Asn1.Asn1ParsingException;
using IAsn1SequenceParser = Org.BouncyCastle.Asn1.IAsn1SequenceParser;
using IAsn1SetParser = Org.BouncyCastle.Asn1.IAsn1SetParser;
using IAsn1Convertible = Org.BouncyCastle.Asn1.IAsn1Convertible;

/// <summary>
/// The parser of the last SET field of a streamed SEQUENCE: once the set has been read to its
/// end, the enclosing sequence is checked for an element after it, which the structure does not
/// allow (github #2516). The check runs once, on whichever of readObject(), getLoadedObject() or
/// toASN1Primitive() reaches the end of the set first.
/// </summary>
internal partial class EndCheckedSetParser : IAsn1SetParser {
	private readonly IAsn1SetParser set;

	private readonly IAsn1SequenceParser seq;

	private readonly string message;

	private bool @checked;

	internal EndCheckedSetParser(IAsn1SetParser set, IAsn1SequenceParser seq, string owner, string @field) {
		this.set = set;
		this.seq = seq;
		this.message = owner + " has an unexpected element after " + @field;
	}

	public virtual IAsn1Convertible ReadObject() {
		IAsn1Convertible o = set.ReadObject();
		if (o == null) {
			CheckEnd();
		}
		return o;
	}

	public virtual Asn1Object GetLoadedObject() {
		Asn1Object p = set.GetLoadedObject();
		CheckEnd();
		return p;
	}

	public virtual Asn1Object ToAsn1Object() {
		try {
			return GetLoadedObject();
		}
		catch (System.IO.IOException e) {
			throw new Asn1ParsingException(e.Message, e);
		}
	}

	private void CheckEnd() {
		if (!@checked) {
			@checked = true;
			if (seq.ReadObject() != null) {
				throw new System.IO.IOException(message);
			}
		}
	}
}
