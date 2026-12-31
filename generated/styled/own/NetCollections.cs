// Collections of .NET in public methods, those of Java inside: both sides see the same content
using System;
using System.Collections;
using System.Collections.Generic;

namespace Org.BouncyCastle.Sharpen;

/** A map of Java as a dictionary; what one side writes the other one sees. */
public sealed class DictionaryView<K, V> : IDictionary<K, V>, IReadOnlyDictionary<K, V>, NetCollections.IView {
	private readonly RawMap map;
	internal DictionaryView(RawMap map) => this.map = map;
	object NetCollections.IView.Of => map;
	public V this[K key] { get => TryGetValue(key, out V value) ? value : throw new KeyNotFoundException(); set => map.RawPut(key, value); }
	public int Count => map.RawSize;
	public bool IsReadOnly => false;
	public ICollection<K> Keys { get { var all = new System.Collections.Generic.List<K>(); foreach (var e in map.Raw()) all.Add((K)e.key); return all; } }
	public ICollection<V> Values { get { var all = new System.Collections.Generic.List<V>(); foreach (var e in map.Raw()) all.Add((V)e.value); return all; } }
	IEnumerable<K> IReadOnlyDictionary<K, V>.Keys => Keys;
	IEnumerable<V> IReadOnlyDictionary<K, V>.Values => Values;
	public bool ContainsKey(K key) => map.RawContains(key ?? throw new ArgumentNullException(nameof(key)));
	public bool TryGetValue(K key, out V value) { bool has = ContainsKey(key); value = has ? (V)map.RawGet(key) : default; return has; }
	public void Add(K key, V value) { if (ContainsKey(key)) throw new ArgumentException("An item with the same key has already been added. Key: " + key); map.RawPut(key, value); }
	public void Add(KeyValuePair<K, V> item) => Add(item.Key, item.Value);
	public bool Remove(K key) { bool has = ContainsKey(key); if (has) map.RawRemove(key); return has; }
	public bool Remove(KeyValuePair<K, V> item) => Contains(item) && Remove(item.Key);
	public bool Contains(KeyValuePair<K, V> item) => TryGetValue(item.Key, out V value) && EqualityComparer<V>.Default.Equals(value, item.Value);
	public void Clear() => map.RawClear();
	public void CopyTo(KeyValuePair<K, V>[] array, int arrayIndex) { foreach (var e in this) array[arrayIndex++] = e; }
	public IEnumerator<KeyValuePair<K, V>> GetEnumerator() { foreach (var (key, value) in map.Raw()) yield return new KeyValuePair<K, V>((K)key, (V)value); }
	IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
}

/** A list of Java as one of .NET; what one side writes the other one sees. */
public sealed class ListView<T> : IList<T>, IReadOnlyList<T>, NetCollections.IView {
	private readonly RawList list;
	internal ListView(RawList list) => this.list = list;
	object NetCollections.IView.Of => list;
	private int Check(int index) => (uint)index < (uint)Count ? index : throw new ArgumentOutOfRangeException(nameof(index));
	public T this[int index] { get => (T)list.RawGet(Check(index)); set => list.RawSet(Check(index), value); }
	public int Count => list.RawSize;
	public bool IsReadOnly => false;
	public void Add(T item) => list.RawInsert(Count, item);
	public void AddRange(IEnumerable<T> items) { foreach (T item in new System.Collections.Generic.List<T>(items)) Add(item); }
	public void Insert(int index, T item) => list.RawInsert(index == Count ? index : Check(index), item);
	public void RemoveAt(int index) => list.RawRemoveAt(Check(index));
	public bool Remove(T item) { int i = IndexOf(item); if (i >= 0) RemoveAt(i); return i >= 0; }
	public void Clear() { for (int i = Count; --i >= 0;) RemoveAt(i); }
	public int IndexOf(T item) { for (int i = 0; i < Count; i++) if (EqualityComparer<T>.Default.Equals(this[i], item)) return i; return -1; }
	public bool Contains(T item) => IndexOf(item) >= 0;
	public void CopyTo(T[] array, int arrayIndex) { foreach (T item in this) array[arrayIndex++] = item; }
	public T[] ToArray() { T[] all = new T[Count]; CopyTo(all, 0); return all; }
	public IEnumerator<T> GetEnumerator() { for (int i = 0; i < Count; i++) yield return this[i]; }
	IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
}

public static class NetCollections {
	internal interface IView { object Of { get; } }

	/** The content of a dictionary of .NET; what is put into it is put into the dictionary as well. */
	private sealed class MapOf<K, V, K1, V1> : Hashtable<K1, V1>, IView {
		private readonly IDictionary<K, V> of;
		public object Of => of;
		internal MapOf(IDictionary<K, V> of) { foreach (var e in of) base.Put((K1)(object)e.Key, (V1)(object)e.Value); this.of = of; }
		public override V1 Put(K1 key, V1 value) { of[(K)(object)key] = (V)(object)value; return base.Put(key, value); }
		public override V1 Remove(object key) { of.Remove((K)key); return base.Remove(key); }
		public override void Clear() { of.Clear(); base.Clear(); }
	}
	/** The same for lists. */
	private sealed class ListOf<T> : Vector<object>, IView {
		private readonly IList<T> of;
		public object Of => of;
		internal ListOf(IList<T> of) { foreach (T one in of) base.Add(one); this.of = of.IsReadOnly ? null : of; }
		public override bool Add(object e) { of?.Add((T)e); return base.Add(e); }
		public override void Add(int index, object e) { of?.Insert(index, (T)e); base.Add(index, e); }
		public override object Set(int index, object e) { if (of != null) of[index] = (T)e; return base.Set(index, e); }
		public override object Remove(int index) { of?.RemoveAt(index); return base.Remove(index); }
		public override void Clear() { of?.Clear(); base.Clear(); }
	}

	public static IDictionary<K, V> ToDictionary<K, V>(RawMap map) =>
		map == null ? null : map is IView { Of: IDictionary<K, V> of } ? of : new DictionaryView<K, V>(map);

	public static ListView<T> ToList<T>(IEnumerable of) {
		if (of == null) return null;
		if (of is RawList list) return new ListView<T>(list);
		var all = new ArrayList<object>();
		foreach (object one in of) all.Add(one);
		return new ListView<T>(all);
	}
	public static ListView<T> ToList<T, E>(Iterator<E> of) {
		var all = new ArrayList<object>();
		while (of.HasNext()) all.Add(of.Next());
		return new ListView<T>(all);
	}
	public static ListView<T> ToList<T>(Enumeration<object> of) {
		var all = new ArrayList<object>();
		while (of.HasMoreElements()) all.Add(of.NextElement());
		return new ListView<T>(all);
	}
	public static System.Collections.Generic.HashSet<T> ToSet<T>(IEnumerable of) => of == null ? null : new System.Collections.Generic.HashSet<T>(ToList<T>(of));

	public static Hashtable<K1, V1> From<K, V, K1, V1>(IDictionary<K, V> of, Hashtable<K1, V1> _) =>
		of == null ? null : of is IView { Of: Hashtable<K1, V1> map } ? map : new MapOf<K, V, K1, V1>(of);
	public static Vector<object> From<T>(IEnumerable<T> of, Vector<object> _) {
		if (of == null) return null;
		if (of is IView { Of: Vector<object> list }) return list;
		return new ListOf<T>(of as IList<T> ?? new System.Collections.Generic.List<T>(of));
	}
	public static Enumeration<object> From<T>(IEnumerable<T> of, Enumeration<object> _) => From(of, (Vector<object>)null)?.Elements();
	public static ArrayList<E> From<T, E>(IEnumerable<T> of, List<E> _) => Array<T, E>(of);
	public static ArrayList<E> From<T, E>(IEnumerable<T> of, Collection<E> _) => Array<T, E>(of);
	public static ArrayList<E> From<T, E>(IEnumerable<T> of, Iterable<E> _) => Array<T, E>(of);
	public static Iterator<E> From<T, E>(IEnumerable<T> of, Iterator<E> _) => Array<T, E>(of)?.Iterator();
	public static Set<E> From<T, E>(IEnumerable<T> of, Set<E> _) { if (of == null) return null; var all = new HashSet_<E>(); foreach (T one in of) all.Add((E)(object)one); return all; }
	private sealed class HashSet_<E> : Org.BouncyCastle.Sharpen.HashSet<E> { }
	private static ArrayList<E> Array<T, E>(IEnumerable<T> of) {
		if (of == null) return null;
		if (of is IView { Of: ArrayList<E> list }) return list;
		var all = new ArrayList<E>(); foreach (T one in of) all.Add((E)(object)one); return all;
	}
}
