/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package pdiffcorrelator;

import java.util.List;

import ghidra.program.model.listing.Function;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Strategy interface for extracting a list of feature hashes from a function.
 * Each implementation captures a different structural aspect of the function
 * (e.g. instruction mnemonics, basic-block-level mnemonic hashes).
 */
public interface FunctionBulker {
	public List<Long> hashes(Function function, TaskMonitor monitor) throws CancelledException;
}
