package com.openring.receiver

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.util.Log
import com.openring.data.ScriptStore
import com.openring.data.db.OpenRingDatabase
import com.openring.domain.Scheduler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

/** Rebuilds OS alarms/work after reboot and wall-clock/time-zone changes. */
class ScriptScheduleRestoreReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action ?: return
        if (action !in setOf(
                Intent.ACTION_BOOT_COMPLETED,
                Intent.ACTION_TIME_CHANGED,
                Intent.ACTION_TIMEZONE_CHANGED
            )
        ) return

        val pendingResult = goAsync()
        val appContext = context.applicationContext
        CoroutineScope(Dispatchers.IO).launch {
            try {
                val dao = OpenRingDatabase.getDatabase(appContext).scriptDao()
                val store = ScriptStore(dao)
                val scheduler = Scheduler(appContext)
                val scripts = dao.getAllScriptsOnce()
                scripts.forEach { script ->
                    runCatching {
                        scheduler.scheduleScript(script.id, store.parseSchedule(script.scheduleJson))
                    }.onFailure { error ->
                        Log.e("OpenRing", "Unable to restore schedule for scriptId=${script.id}", error)
                    }
                }
                Log.i("OpenRing", "Restored schedules after system event=$action count=${scripts.size}")
            } catch (error: Exception) {
                Log.e("OpenRing", "Schedule restore failed after system event=$action", error)
            } finally {
                pendingResult.finish()
            }
        }
    }
}
