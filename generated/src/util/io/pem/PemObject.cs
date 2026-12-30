namespace Org.BouncyCastle.Utilities.IO.Pem;

using Org.BouncyCastle.Sharpen;

/*
 * A generic PEM object - type, header properties, and byte content.
 */
public partial class PemObject : PemObjectGenerator {
	private static readonly List<object> EMPTY_LIST = Org.BouncyCastle.Sharpen.Collections.UnmodifiableList(new ArrayList<object>());

	private string type;

	private List<object> headers;

	private byte[] content;

	/*
	 * Generic constructor for object without headers.
	 *
	 * @param type pem object type.
	 * @param content the binary content of the object.
	 */
	public PemObject(string type, byte[] content) : this(type, Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Utilities.IO.Pem.PemHeader>(EMPTY_LIST), content) {
	}

	/*
	 * Generic constructor for object with headers.
	 *
	 * @param type pem object type.
	 * @param headers a list of PemHeader objects.
	 * @param content the binary content of the object.
	 */
	public PemObject(string type, System.Collections.Generic.IList<global::Org.BouncyCastle.Utilities.IO.Pem.PemHeader> headers, byte[] content) {
		List<object> headers_ = Org.BouncyCastle.Sharpen.NetCollections.From(headers, (List<object>)null);
		this.type = type;
		this.headers = Org.BouncyCastle.Sharpen.Collections.UnmodifiableList(headers_);
		this.content = content;
	}

	public virtual string Type {
		get {
			return type;
		}
	}

	public virtual System.Collections.Generic.IList<global::Org.BouncyCastle.Utilities.IO.Pem.PemHeader> Headers {
		get {
			return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Utilities.IO.Pem.PemHeader>(headers);
		}
	}

	public virtual byte[] Content {
		get {
			return content;
		}
	}

	public virtual PemObject Generate() {
		return this;
	}
}
