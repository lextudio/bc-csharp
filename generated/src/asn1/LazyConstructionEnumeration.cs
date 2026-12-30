namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

internal partial class LazyConstructionEnumeration : Enumeration<object> {
	private Asn1InputStream aIn;

	private object nextObj;

	public LazyConstructionEnumeration(byte[] encoded, int depth) {
		aIn = new Asn1InputStream(encoded, true, depth);
		nextObj = ReadObject();
	}

	public virtual bool HasMoreElements() {
		return nextObj != null;
	}

	public virtual object NextElement() {
		if (nextObj != null) {
			object o = nextObj;
			nextObj = ReadObject();
			return o;
		}
		throw new NoSuchElementException();
	}

	private object ReadObject() {
		try {
			return aIn.ReadObject();
		}
		catch (System.IO.IOException e) {
			throw new Asn1ParsingException("malformed ASN.1: " + Strings.Of(e), e);
		}
	}
}
