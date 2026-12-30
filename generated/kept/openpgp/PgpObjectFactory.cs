using System.Collections.Generic;
using System.IO;

namespace Org.BouncyCastle.Bcpg.OpenPgp
{
    partial class PgpObjectFactory
    {

        /// <summary>
        /// Return all available objects in a list.
        /// </summary>
        /// <returns>An <c>IList</c> containing all objects from this factory, in order.</returns>
        public IList<PgpObject> AllPgpObjects()
        {
            var result = new List<PgpObject>();
            PgpObject pgpObject;
            while ((pgpObject = NextPgpObject()) != null)
            {
                result.Add(pgpObject);
            }
            return result;
        }

        /// <summary>
        /// Read all available objects, returning only those that are assignable to the specified type.
        /// </summary>
        /// <returns>An <see cref="IList{T}"/> containing the filtered objects from this factory, in order.</returns>
        public IList<T> FilterPgpObjects<T>()
            where T : PgpObject
        {
            var result = new List<T>();
            PgpObject pgpObject;
            while ((pgpObject = NextPgpObject()) != null)
            {
                if (pgpObject is T t)
                {
                    result.Add(t);
                }
            }
            return result;
        }
    }
}
