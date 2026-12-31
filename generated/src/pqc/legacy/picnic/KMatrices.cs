namespace Org.BouncyCastle.Pqc.Crypto.Picnic;

using Org.BouncyCastle.Sharpen;

public partial class KMatrices {
	private int nmatrices;

	private int rows;

	private int columns;

	private int[] data;

	public KMatrices(int nmatrices, int rows, int columns, uint[] data) {
		int[] data_ = ((int[])(object)data);
		this.nmatrices = nmatrices;
		this.rows = rows;
		this.columns = columns;
		this.data = data_;
	}

	public virtual int Nmatrices {
		get {
			return nmatrices;
		}
	}

	public virtual int Size {
		get {
			return rows * columns;
		}
	}

	public virtual int Rows {
		get {
			return rows;
		}
	}

	public virtual int Columns {
		get {
			return columns;
		}
	}

	public virtual uint[] Data {
		get {
			return (uint[])(object)(data);
		}
	}
}
