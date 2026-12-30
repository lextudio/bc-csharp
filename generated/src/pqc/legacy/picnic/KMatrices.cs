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

	public virtual int GetNmatrices() {
		return nmatrices;
	}

	public virtual int GetSize() {
		return rows * columns;
	}

	public virtual int GetRows() {
		return rows;
	}

	public virtual int GetColumns() {
		return columns;
	}

	public virtual uint[] GetData() {
		return (uint[])(object)(data);
	}
}
