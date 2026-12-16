package io.github.wonceylan.wishghost.program

import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File

/**
 * Guarded Programs 持久化存储接口（与 Android 文件系统解耦，便于 JVM 单测）。
 */
interface GuardedProgramStore {
    fun save(program: GuardedProgram, nowSec: Long): StoredGuardedProgram
    fun get(name: String): StoredGuardedProgram?
    fun list(): List<StoredGuardedProgram>
    fun delete(name: String): Boolean
}

/**
 * 内存实现（用于 JVM 单元测试与默认回退）。
 */
class InMemoryGuardedProgramStore : GuardedProgramStore {
    private val lock = Any()
    private val map = LinkedHashMap<String, StoredGuardedProgram>()

    override fun save(program: GuardedProgram, nowSec: Long): StoredGuardedProgram = synchronized(lock) {
        val existing = map[program.name]
        val stored = StoredGuardedProgram(
            program = program,
            createdAtSec = existing?.createdAtSec ?: nowSec,
            updatedAtSec = nowSec,
        )
        map[program.name] = stored
        stored
    }

    override fun get(name: String): StoredGuardedProgram? = synchronized(lock) {
        map[name]
    }

    override fun list(): List<StoredGuardedProgram> = synchronized(lock) {
        map.values.sortedBy { it.program.name }
    }

    override fun delete(name: String): Boolean = synchronized(lock) {
        map.remove(name) != null
    }
}

/**
 * 本地文件持久化实现：每个程序存为 `<directory>/<name>.json`，采用临时文件原子替换。
 */
class FileGuardedProgramStore(
    private val directory: File,
) : GuardedProgramStore {

    private val lock = Any()
    private val json = Json {
        encodeDefaults = true
        explicitNulls = false
        ignoreUnknownKeys = true
    }

    override fun save(program: GuardedProgram, nowSec: Long): StoredGuardedProgram = synchronized(lock) {
        require(GuardedProgramParser.isValidProgramName(program.name)) {
            "非法程序名称: ${program.name}"
        }
        if (!directory.exists()) {
            directory.mkdirs()
        }
        val existing = readFileUnsafe(fileFor(program.name))
        val stored = StoredGuardedProgram(
            program = program,
            createdAtSec = existing?.createdAtSec ?: nowSec,
            updatedAtSec = nowSec,
        )
        val target = fileFor(program.name)
        val tmp = File(directory, "${program.name}.json.tmp")
        tmp.writeText(json.encodeToString(stored), Charsets.UTF_8)
        if (!tmp.renameTo(target)) {
            target.writeText(json.encodeToString(stored), Charsets.UTF_8)
            tmp.delete()
        }
        stored
    }

    override fun get(name: String): StoredGuardedProgram? = synchronized(lock) {
        if (!GuardedProgramParser.isValidProgramName(name)) return null
        readFileUnsafe(fileFor(name))
    }

    override fun list(): List<StoredGuardedProgram> = synchronized(lock) {
        if (!directory.exists() || !directory.isDirectory) return emptyList()
        val files = directory.listFiles { file ->
            file.isFile && file.name.endsWith(".json")
        } ?: return emptyList()
        files.mapNotNull { readFileUnsafe(it) }
            .sortedBy { it.program.name }
    }

    override fun delete(name: String): Boolean = synchronized(lock) {
        if (!GuardedProgramParser.isValidProgramName(name)) return false
        val target = fileFor(name)
        if (!target.exists()) return false
        target.delete()
    }

    private fun fileFor(name: String): File = File(directory, "$name.json")

    private fun readFileUnsafe(file: File): StoredGuardedProgram? {
        if (!file.exists() || !file.isFile) return null
        return runCatching {
            val raw = file.readText(Charsets.UTF_8)
            json.decodeFromString<StoredGuardedProgram>(raw)
        }.getOrNull()
    }
}
