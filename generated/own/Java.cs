using System;
using System.Buffers.Binary;
namespace Org.BouncyCastle.Sharpen;
public class Hashtable<K, V> : HashMap<K, V> {
	public Hashtable() { }
	public Hashtable(int size) : base(size) { }
	public Hashtable(int size, float load) : base(size) { }
	public Hashtable(Map<K, V> of) : base(of) { }
	public virtual Enumeration<K> Keys() => new IteratorEnumeration<K>(KeySet().Iterator());
	public virtual Enumeration<V> Elements() => new IteratorEnumeration<V>(Values().Iterator());
}
public sealed class IteratorEnumeration<E>(Iterator<E> of) : Enumeration<E> { public bool HasMoreElements() => of.HasNext(); public E NextElement() => of.Next(); }
public class Vector<E> : ArrayList<E> {
	public int Count => Size();
	public Vector() { }
	public Vector(int size) : base(size) { }
	public Vector(int size, int more) : base(size) { }
	public Vector(Collection<E> of) : base(of) { }
	public virtual void TrimToSize() { }
	public virtual void AddElement(E e) => Add(e);
	public virtual E ElementAt(int i) => Get(i);
	public virtual E FirstElement() => Get(0);
	public virtual E LastElement() => Get(Size() - 1);
	public virtual void InsertElementAt(E e, int i) => Add(i, e);
	public virtual void RemoveElementAt(int i) => Remove(i);
	public virtual bool RemoveElement(object e) { int i = IndexOf(e); if (i >= 0) Remove(i); return i >= 0; }
	public virtual void SetElementAt(E e, int i) => Set(i, e);
	public virtual void CopyInto(object[] to) { for (int i = 0; i < Size(); i++) to[i] = Get(i); }
	public virtual void RemoveAllElements() => Clear();
	public virtual Enumeration<E> Elements() => new IteratorEnumeration<E>(Iterator());
}
public class Stack<E> : Vector<E> {
	public virtual E Push(E e) { Add(e); return e; }
	public virtual E Peek() => Size() == 0 ? throw new NoSuchElementException("The stack is empty.") : Get(Size() - 1);
	public virtual E Pop() { E e = Peek(); RemoveAt(Size() - 1); return e; }
	protected virtual void RemoveAt(int i) => Remove(i);
	public virtual bool Empty() => IsEmpty();
}
public interface Destroyable : System.IDisposable { void Destroy() => Dispose(); bool IsDestroyed() => false; void System.IDisposable.Dispose() => Destroy(); }
public class DestroyFailedException : System.Exception { }
public class PushbackInputStream(InputStream of, int size = 1) : FilterInputStream(of) {
	int back = -1;
	public override int Read() { int b = back; back = -1; return b >= 0 ? b : @in.Read(); }
	public override int ReadInto(byte[] b, int off, int len) { if (len == 0 || back < 0) return @in.ReadInto(b, off, len); b[off] = (byte)Read(); return 1; }
	public virtual void Unread(int b) { if (back >= 0) throw new System.IO.IOException("Push back buffer is full"); back = b & 0xFF; }
}
public class DataInputStream(InputStream of) : FilterInputStream(of), DataInput {
	byte[] Next(int n) { byte[] b = new byte[n]; ReadFully(b); return b; }
	public void ReadFully(byte[] b) => ReadFully(b, 0, b.Length);
	public void ReadFully(byte[] b, int off, int len) { while (len > 0) { int n = @in.ReadInto(b, off, len); if (n < 0) throw new System.IO.EndOfStreamException(); off += n; len -= n; } }
	public bool ReadBoolean() => ReadUnsignedByte() != 0;
	public byte ReadByte() => (byte)ReadUnsignedByte();
	public char ReadChar() => (char)ReadUnsignedShort();
	public double ReadDouble() => BitConverter.Int64BitsToDouble(ReadLong());
	public float ReadFloat() => BitConverter.Int32BitsToSingle(ReadInt());
	public int ReadInt() => BinaryPrimitives.ReadInt32BigEndian(Next(4));
	public long ReadLong() => BinaryPrimitives.ReadInt64BigEndian(Next(8));
	public short ReadShort() => BinaryPrimitives.ReadInt16BigEndian(Next(2));
	public int ReadUnsignedShort() => BinaryPrimitives.ReadUInt16BigEndian(Next(2));
	public int ReadUnsignedByte() { int b = @in.Read(); return b < 0 ? throw new System.IO.EndOfStreamException() : b; }
	public string ReadLine() => throw new NotSupportedException();
	public string ReadUTF() => System.Text.Encoding.UTF8.GetString(Next(ReadUnsignedShort()));
	public int SkipBytes(int n) => (int)@in.Skip(n);
}
public class DataOutputStream(OutputStream of) : FilterOutputStream(of), DataOutput {
	void Put(int n, long v) { byte[] b = new byte[8]; BinaryPrimitives.WriteInt64BigEndian(b, v); @out.Write(b, 8 - n, n); }
	public void WriteBoolean(bool v) => Put(1, v ? 1 : 0);
	public void WriteByte(int v) => Put(1, v);
	public void WriteBytes(string s) { foreach (char c in s) Put(1, c); }
	public void WriteChar(int v) => Put(2, v);
	public void WriteChars(string s) { foreach (char c in s) Put(2, c); }
	public void WriteDouble(double v) => WriteLong(BitConverter.DoubleToInt64Bits(v));
	public void WriteFloat(float v) => WriteInt(BitConverter.SingleToInt32Bits(v));
	public void WriteInt(int v) => Put(4, v);
	public void WriteLong(long v) => Put(8, v);
	public void WriteShort(int v) => Put(2, v);
	public void WriteUTF(string s) { byte[] b = System.Text.Encoding.UTF8.GetBytes(s); Put(2, b.Length); @out.Write(b, 0, b.Length); }
}
public class LinkedList<E> : ArrayList<E>, Deque<E> {
	public LinkedList() { }
	public LinkedList(Collection<E> c) : base(c) { }
	public E Element() => GetFirst();
	public Iterator<E> DescendingIterator() => throw new NotSupportedException();
	public void AddFirst(E e) => Add(0, e);
	public void AddLast(E e) => Add(e);
	public E GetFirst() => Peek() ?? throw new NoSuchElementException("empty");
	public E GetLast() => Get(Size() - 1);
	public E Peek() => Size() == 0 ? default : Get(0);
	public E Poll() => Size() == 0 ? default : Remove(0);
	public bool Offer(E e) => Add(e);
	public E Remove() => Size() == 0 ? throw new NoSuchElementException("empty") : Remove(0);
	public E RemoveFirst() => Remove();
	public E RemoveLast() => Remove(Size() - 1);
	public void Push(E e) => Add(0, e);
	public E Pop() => Remove();
	public E PeekFirst() => Peek();
	public E PeekLast() => Size() == 0 ? default : Get(Size() - 1);
	public E PollFirst() => Poll();
	public E PollLast() => Size() == 0 ? default : Remove(Size() - 1);
}
public class WeakHashMap<K, V> : HashMap<K, V> { }
public class SimpleTimeZone(int offset, string id) : TimeZone(ZoneId.Of("Z")) { }
public class AccessControlException : System.Exception { }
public class StringTokenizer(string text, string between = " \t\n\r\f", bool own = false) {
	readonly System.Collections.Generic.List<string> all = Cut(text, between, own); int at;
	static System.Collections.Generic.List<string> Cut(string text, string between, bool own) {
		var all = new System.Collections.Generic.List<string>(); int from = 0;
		for (int i = 0; i <= text.Length; i++) if (i == text.Length || between.Contains(text[i])) { if (i > from) all.Add(text[from..i]); if (own && i < text.Length) all.Add(text[i].ToString()); from = i + 1; }
		return all;
	}
	public bool HasMoreElements() => HasMoreTokens();
	public bool HasMoreTokens() => at < all.Count;
	public string NextToken() => all[at++];
	public int CountTokens() => all.Count - at;
}
public sealed class Level { public static readonly Level FINE = new(), INFO = new(), WARNING = new(); }
public sealed class LockedMap<K, V>(Map<K, V> of) : HashMap<K, V> {
	public override V Get(object k) { lock (of) return of.Get(k); }
	public override V Put(K k, V v) { lock (of) return of.Put(k, v); }
	public override V Remove(object k) { lock (of) return of.Remove(k); }
	public override bool ContainsKey(object k) { lock (of) return of.ContainsKey(k); }
}
public class SequenceInputStream(InputStream a, InputStream b) : InputStream {
	public override int Read() { int c = a.Read(); return c >= 0 ? c : b.Read(); }
}
