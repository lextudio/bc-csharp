/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements. See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License. You may obtain a copy of the License at
 *
 * https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 */
/*
 * This package is based on the work done by Keiron Liddle, Aftex Software
 * <keiron@aftexsw.com> to whom the Ant project is very grateful for his
 * great code.
 */
namespace Org.BouncyCastle.Utilities.Bzip2;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// Base class for both the compress and decompress classes.
/// Holds common arrays, and static data.
/// </summary>
public partial interface IBZip2Constants {
	public const int baseBlockSize = 100000;

	public const int MaxAlphaSize = 258;

	public const int MaxCodeLen = 20;

	public const int MaxCodeLenGen = 17;

	public const int Runa = 0;

	public const int Runb = 1;

	public const int NGroups = 6;

	public const int GSize = 50;

	public const int NIters = 4;

	public const int MaxSelectors = (2 + (900000 / IBZip2Constants.GSize));

	public const int NumOvershootBytes = 20;
}
