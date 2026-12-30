namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

public partial class SupplementalDataEntry {
	protected int dataType;

	protected byte[] data;

	public SupplementalDataEntry(int dataType, byte[] data) {
		this.dataType = dataType;
		this.data = data;
	}

	public virtual int DataType {
		get {
			return dataType;
		}
	}

	public virtual byte[] Data {
		get {
			return data;
		}
	}
}
